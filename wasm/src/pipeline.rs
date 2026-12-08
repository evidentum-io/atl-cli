//! One receipt, one file hash: the steps of `atl-cli verify <file> <receipt> --json`.
//!
//! The command line reads the receipt and the file from disk and hashes the file; here the caller
//! hands over the receipt bytes and the file's SHA-256. Everything after that is `atl-cli`'s own
//! code, called in `atl-cli`'s order (`verify_single`): receipt parse, hash comparison,
//! `atl-core`'s receipt checks under the pinned log key if there is one, the checkpoint-signature
//! status, the anchor facts (RFC 3161 offline, Bitcoin pending), the verification method, the
//! optional block-explorer pass, and the JSON renderer whose text is returned as is.

use atl_cli_logic::capture;

use crate::ots_width;
use atl_cli_logic::cli::VerificationMode;
use atl_cli_logic::error::CliError;
use atl_cli_logic::net::bitcoin::Session;
use atl_cli_logic::output::json::print_single_result;
use atl_cli_logic::verify::anchor::{
    AnchorDetails, AnchorVerificationResult, establish_anchor_facts, offline_results,
};
use atl_cli_logic::verify::file::{MAX_RECEIPT_SIZE, compare_hash, parse_receipt};
use atl_cli_logic::verify::log_key::{CheckpointSignature, LogKey, verify_core};
use atl_cli_logic::verify::method::VerificationMethod;
use atl_cli_logic::verify::online::{
    OnlineConfig, receipt_requires_network, verify_anchors_online,
};
use atl_cli_logic::verify::policy::AnchorPolicy;
use atl_cli_logic::verify::single::SingleVerificationResult;
use atl_core::TrustStore;

/// Where block headers come from, when the caller allows the network.
///
/// Whoever polls the verification's future must keep this session entered
/// ([`Session::enter`]) around every poll.
pub struct OnlineAccess {
    /// The transport, the clock and the header cache of this verification.
    pub session: Session,
}

/// Everything one verification needs.
pub struct Request {
    /// The bytes of the `.atl` receipt.
    pub receipt: Vec<u8>,
    /// SHA-256 of the file the receipt is checked against.
    pub file_sha256: [u8; 32],
    /// The name shown as `source_file` in the result (the file's name).
    pub source_name: String,
    /// The name shown as `receipt_file` in the result (the receipt's name).
    pub receipt_name: String,
    /// The log operator's pinned public key (`--log-key`); `None` checks no signature.
    pub log_key: Option<LogKey>,
    /// TSA trust material; `None` when the caller has none.
    pub trust: Option<TrustStore>,
    /// Block-explorer access; `None` verifies offline.
    pub online: Option<OnlineAccess>,
}

/// What `atl-cli verify --json` would have produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The process exit code: 0 valid, 1 invalid, 2 error, 3 untrusted.
    pub exit_code: i32,
    /// The JSON document the command prints to stdout; empty when the run ended in an error.
    pub json: String,
    /// The message the command prints to stderr when the run ended in an error; empty otherwise.
    pub error: String,
}

/// Run one verification.
///
/// Never panics and never reports a verdict it did not compute: a run that cannot finish returns
/// exit code 2 and the reason, with no JSON.
#[allow(
    clippy::future_not_send,
    reason = "the module runs on one thread; the block lookup session is an `Rc`"
)]
pub async fn verify(request: Request) -> Outcome {
    match run(request).await {
        Ok(outcome) => outcome,
        Err(error) => Outcome {
            exit_code: error.exit_code().code(),
            json: String::new(),
            error: error.to_string(),
        },
    }
}

#[allow(
    clippy::future_not_send,
    reason = "the module runs on one thread; the block lookup session is an `Rc`"
)]
async fn run(request: Request) -> Result<Outcome, CliError> {
    let contents = receipt_text(&request.receipt, &request.receipt_name)?;
    let receipt = parse_receipt(contents)?;
    let file_hash_valid = compare_hash(&request.file_sha256, &receipt.entry().payload_hash);

    let log_key = request.log_key.as_ref();
    let core_result =
        verify_core(&receipt, log_key).map_err(|e| CliError::VerificationFailed(e.to_string()))?;
    let signature = CheckpointSignature::from_core(log_key.is_some(), core_result.signature_status);

    // The Bitcoin proofs are read with the integer width `atl-cli` reads them with (`ots_width`).
    let repair = ots_width::repair(&receipt)?;
    let anchor_facts =
        establish_anchor_facts(repair.receipt.as_ref().unwrap_or(&receipt), request.trust.as_ref());
    let mut anchor_results = offline_results(&receipt, &anchor_facts);
    repair.apply(&mut anchor_results);
    let method = VerificationMethod::new(receipt.spec_version(), log_key);
    let mut result = SingleVerificationResult {
        source_path: request.source_name.into(),
        receipt_path: request.receipt_name.into(),
        file_hash: request.file_sha256,
        receipt,
        file_hash_valid,
        core_result,
        signature,
        method,
        anchor_results,
        anchor_facts,
        policy: AnchorPolicy::from_allow_single_anchor(false),
    };

    let mode = settle_mode(&mut result, request.online).await?;

    // The renderer prints through the captured `println!`; start from an empty buffer.
    drop(capture::take());
    print_single_result(&result, mode)?;
    Ok(Outcome {
        exit_code: result.verdict().status.exit_code().code(),
        json: capture::take(),
        error: String::new(),
    })
}

/// Run the block-explorer pass when the receipt has anything for it and the caller allows it.
///
/// When the pass could not obtain a header for any height (no network, every source refused),
/// the result is the offline one and the mode says so.
#[allow(
    clippy::future_not_send,
    reason = "the module runs on one thread; the block lookup session is an `Rc`"
)]
async fn settle_mode(
    result: &mut SingleVerificationResult,
    online: Option<OnlineAccess>,
) -> Result<VerificationMode, CliError> {
    let Some(access) = online else { return Ok(VerificationMode::Offline) };
    if !receipt_requires_network(&result.anchor_facts) {
        return Ok(VerificationMode::Offline);
    }

    let offline_result = result.clone();
    verify_anchors_online(result, &OnlineConfig::default()).await?;
    publish_roots_as_reported(&mut result.anchor_results);
    let stats = access.session.stats();

    if stats.nothing_answered() {
        *result = offline_result;
        return Ok(VerificationMode::Offline);
    }
    Ok(VerificationMode::Online)
}

/// The part of `atl-cli`'s `load_receipt` that precedes the parse, from bytes instead of a path:
/// the size limit, then the text. The parse itself is `parse_receipt`, the same function.
fn receipt_text<'a>(bytes: &'a [u8], name: &str) -> Result<&'a str, CliError> {
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if size > MAX_RECEIPT_SIZE {
        return Err(CliError::FileTooLarge {
            path: name.into(),
            size_bytes: size,
            max_bytes: MAX_RECEIPT_SIZE,
        });
    }
    std::str::from_utf8(bytes).map_err(|_| {
        CliError::file_read_error(
            name,
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "stream did not contain valid UTF-8",
            ),
        )
    })
}

/// The root of the header the sources agreed on is published as the first source wrote it.
///
/// The lookup hands `atl-core` the agreed root in lowercase, so that sources writing the same bytes
/// in capitals do not refute a true match; `atl-cli` publishes the text the first source gave, and
/// so does the result here, whatever way the comparison went.
fn publish_roots_as_reported(results: &mut [AnchorVerificationResult]) {
    for result in results {
        if let AnchorDetails::Bitcoin { block_merkle_root: Some(root), block_sources, .. } =
            &mut result.details
            && let Some(first) = block_sources.first()
        {
            *root = format!("sha256:{}", first.merkle_root);
        }
    }
}
