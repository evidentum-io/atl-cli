//! The log operator's pinned public key and the checkpoint-signature status
//! derived from it.
//!
//! The key is trust material the caller obtained out of band and passes with
//! `--log-key`; this crate never fetches it. Everything key-related that the
//! rest of the crate needs lives here: parsing the flag value
//! ([`parse_log_key`]), running the core check under it
//! ([`verify_core`]), and turning the core's answer into the one status the
//! renderers print ([`CheckpointSignature`]).

use atl_core::{
    compute_key_id, verify_receipt_with_key_and_options, verify_receipt_with_options, AtlResult,
    CheckpointVerifier, Receipt, SignatureMode, SignatureStatus, VerificationError,
    VerificationResult, VerifyOptions,
};

/// Prefix of the textual key form.
const PREFIX: &str = "base64:";
/// Length of an Ed25519 public key in bytes.
const KEY_LEN: usize = 32;
/// Length of the standard padded base64 form of 32 bytes.
const ENCODED_LEN: usize = 44;

/// Why a `--log-key` value was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LogKeyError {
    /// The value does not start with `base64:`.
    #[error("log key must start with `base64:`")]
    MissingPrefix,
    /// The text after `base64:` is not exactly 44 characters.
    #[error("log key must be `base64:` followed by 44 characters (32 bytes, padded)")]
    BadLength,
    /// A character outside the standard base64 alphabet, or misplaced padding.
    #[error("log key must be standard padded base64 (RFC 4648 section 4)")]
    BadEncoding,
    /// The 32 bytes are not an Ed25519 public key.
    #[error("log key is not a valid Ed25519 public key")]
    NotEd25519,
}

/// A validated Ed25519 public key of the log operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogKey([u8; KEY_LEN]);

impl LogKey {
    /// The raw 32 key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// Value of one base64 alphabet character (standard alphabet).
const fn sextet(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly decode 44 characters of padded standard base64 into 32 bytes.
///
/// Rejects anything but the canonical encoding: other alphabets, missing or
/// misplaced padding, whitespace, and non-zero trailing bits.
fn decode_key(text: &[u8]) -> Result<[u8; KEY_LEN], LogKeyError> {
    if text.len() != ENCODED_LEN {
        return Err(LogKeyError::BadLength);
    }
    // 32 bytes = 10 full groups (40 characters) + 2 bytes in a last group of
    // three characters and one `=`.
    let (body, tail) = text.split_at(ENCODED_LEN - 4);
    let mut out = [0u8; KEY_LEN];
    for (group, chunk) in body.as_chunks::<4>().0.iter().enumerate() {
        let mut acc = 0u32;
        for &c in chunk {
            acc = (acc << 6) | u32::from(sextet(c).ok_or(LogKeyError::BadEncoding)?);
        }
        let bytes = acc.to_be_bytes();
        out[group * 3..group * 3 + 3].copy_from_slice(&bytes[1..4]);
    }
    let [a, b, c, pad] = <[u8; 4]>::try_from(tail).map_err(|_| LogKeyError::BadLength)?;
    if pad != b'=' {
        return Err(LogKeyError::BadEncoding);
    }
    let (a, b, c) = (
        sextet(a).ok_or(LogKeyError::BadEncoding)?,
        sextet(b).ok_or(LogKeyError::BadEncoding)?,
        sextet(c).ok_or(LogKeyError::BadEncoding)?,
    );
    // The last character carries 4 data bits and 2 bits that must be zero.
    if c & 0b11 != 0 {
        return Err(LogKeyError::BadEncoding);
    }
    out[30] = (a << 2) | (b >> 4);
    out[31] = (b << 4) | (c >> 2);
    Ok(out)
}

/// Parse a `--log-key` value: `base64:` + padded standard base64 of a valid
/// Ed25519 public key. Used as the clap value parser, so a refusal is an
/// argument error before anything is hashed.
///
/// # Errors
///
/// [`LogKeyError`] naming the first rule the value breaks.
pub fn parse_log_key(value: &str) -> Result<LogKey, LogKeyError> {
    let encoded = value
        .strip_prefix(PREFIX)
        .ok_or(LogKeyError::MissingPrefix)?;
    let bytes = decode_key(encoded.as_bytes())?;
    CheckpointVerifier::from_bytes(&bytes).map_err(|_| LogKeyError::NotEd25519)?;
    Ok(LogKey(bytes))
}

/// The canonical `key_id` of `key`: `sha256:` and the lowercase hex of the
/// SHA-256 of the 32 key bytes.
pub(crate) fn canonical_key_id(key: &LogKey) -> String {
    format!("sha256:{}", hex::encode(compute_key_id(key.as_bytes())))
}

/// Whether the core runs this error's step after the signature step. The core
/// checks the inclusion proof, then the signature, then the Super-Tree proof,
/// then anchors and the trust threshold.
fn is_reported_after_signature(error: &VerificationError) -> bool {
    match error {
        VerificationError::SuperInclusionFailed { .. }
        | VerificationError::SuperConsistencyFailed { .. }
        | VerificationError::AnchorFinding { .. }
        | VerificationError::NoTrustAnchor { .. }
        | VerificationError::SourceTextNotChecked => true,
        VerificationError::InvalidHash { field, .. } => field.starts_with("super_proof."),
        _ => false,
    }
}

/// Turn a signature the core accepted into a refusal when the receipt's
/// `key_id` is not the pinned key's canonical `key_id`.
///
/// The core accepts any spelling of the identifier that decodes to the same
/// bytes; the receipt's `key_id` string must equal the canonical text exactly.
/// The refusal is the core's own `SignatureFailed`, placed where the core
/// would have reported it (after the inclusion proof, before the Super-Tree
/// proof), so the reason order does not change.
fn require_canonical_key_id(receipt: &Receipt, key: &LogKey, result: &mut VerificationResult) {
    if result.signature_status != SignatureStatus::Verified
        || receipt.proof().checkpoint.key_id == canonical_key_id(key)
    {
        return;
    }
    result.signature_status = SignatureStatus::Failed;
    result.signature_valid = false;
    result.is_valid = false;
    let at = result
        .errors
        .iter()
        .position(is_reported_after_signature)
        .unwrap_or(result.errors.len());
    result.errors.insert(at, VerificationError::SignatureFailed);
}

/// Run the receipt-level core verification, with the signature checked under
/// `log_key` when one was given.
///
/// With a key the core runs in [`SignatureMode::Require`], so a signature
/// that does not verify (or a `key_id` that is not the key's SHA-256) is
/// reported as a receipt-level `SignatureFailed`. A signature the core
/// accepts under a differently spelled `key_id` is refused here the same way.
/// Without a key the call is the same anchor-skipping call as before the flag
/// existed.
///
/// # Errors
///
/// The core's error if it could not run (malformed receipt structure).
pub fn verify_core(receipt: &Receipt, log_key: Option<&LogKey>) -> AtlResult<VerificationResult> {
    let options = VerifyOptions {
        skip_anchors: true,
        signature_mode: if log_key.is_some() {
            SignatureMode::Require
        } else {
            SignatureMode::default()
        },
        ..VerifyOptions::default()
    };
    match log_key {
        Some(key) => {
            let mut result = verify_receipt_with_key_and_options(receipt, key.as_bytes(), options)?;
            require_canonical_key_id(receipt, key, &mut result);
            Ok(result)
        }
        None => verify_receipt_with_options(receipt, options),
    }
}

/// What is known about the checkpoint signature of one verified receipt.
///
/// The single place that maps the core's [`SignatureStatus`] to something
/// printable: both renderers read the string forms below and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointSignature {
    /// Verified under the supplied key.
    Verified,
    /// Did not verify under the supplied key, or its `key_id` is not that
    /// key's SHA-256.
    Failed,
    /// No key was supplied.
    NotCheckedNoKey,
    /// A key was supplied but the core stopped before the signature step.
    NotCheckedStopped,
}

impl CheckpointSignature {
    /// Map the core's status. `key_supplied` is whether `--log-key` was given.
    #[must_use]
    pub const fn from_core(key_supplied: bool, status: SignatureStatus) -> Self {
        if !key_supplied {
            return Self::NotCheckedNoKey;
        }
        match status {
            SignatureStatus::Verified => Self::Verified,
            SignatureStatus::Failed | SignatureStatus::KeyMismatch => Self::Failed,
            SignatureStatus::Skipped => Self::NotCheckedStopped,
        }
    }

    /// The machine-readable word: `verified`, `failed` or `not_checked`.
    #[must_use]
    pub const fn as_json_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::NotCheckedNoKey | Self::NotCheckedStopped => "not_checked",
        }
    }

    /// The human-readable status line.
    #[must_use]
    pub const fn human_line(self) -> &'static str {
        match self {
            Self::Verified => "Checkpoint signature: verified",
            Self::Failed => "Checkpoint signature: FAILED (does not verify under --log-key)",
            Self::NotCheckedNoKey => "Checkpoint signature: not checked (no --log-key)",
            Self::NotCheckedStopped => {
                "Checkpoint signature: not checked (verification stopped before signature check)"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_encoded() -> String {
        // Real Ed25519 public key (RFC 8032 test vector 1).
        "base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=".to_string()
    }

    fn reject(value: &str) {
        assert!(parse_log_key(value).is_err(), "must reject {value:?}");
    }

    #[test]
    fn should_accept_canonical_key() {
        let key = parse_log_key(&valid_encoded()).unwrap();
        assert_eq!(key.as_bytes()[0], 0xd7);
        assert_eq!(key.as_bytes()[31], 0x1a);
    }

    #[test]
    fn should_reject_log_key_when_prefix_case_differs() {
        reject(&valid_encoded().replacen("base64:", "BASE64:", 1));
    }

    #[test]
    fn should_reject_log_key_when_whitespace_present() {
        let v = valid_encoded();
        reject(&format!(" {v}"));
        reject(&format!("{v} "));
        reject(&format!("{v}\n"));
        reject(&format!("{}\n{}", &v[..20], &v[20..]));
        reject(&format!("{} {}", &v[..20], &v[20..]));
    }

    #[test]
    fn should_reject_log_key_when_no_prefix() {
        reject(&valid_encoded()["base64:".len()..]);
    }

    #[test]
    fn should_reject_log_key_when_hex_pem_or_der() {
        reject("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        reject("base64:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        reject("-----BEGIN PUBLIC KEY-----");
        reject("base64:MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=");
    }

    #[test]
    fn should_reject_log_key_when_base64url_alphabet() {
        // `/` replaced by `_`.
        reject("base64:11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo=");
        reject("base64:11qYAYKxCrfVS-7TyWQHOg7hcvPapiMlrwIaaPcHURo=");
    }

    #[test]
    fn should_reject_log_key_when_padding_missing() {
        reject("base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo");
        reject("base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo==");
    }

    #[test]
    fn should_reject_log_key_when_trailing_bits_nonzero() {
        // `o` -> `p`: same 32 bytes under a lenient decoder.
        reject("base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURp=");
    }

    #[test]
    fn should_reject_log_key_when_empty() {
        reject("");
        reject("base64:");
    }

    #[test]
    fn should_reject_log_key_when_non_ascii() {
        // Cyrillic capital A in place of Latin A.
        reject("base64:11qYАYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=");
    }

    #[test]
    fn should_reject_log_key_when_wrong_type() {
        reject("/tmp/log.key");
        reject(
            r#"{"key":"base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=","key_id":"sha256:00","sig_alg":"ed25519"}"#,
        );
    }

    #[test]
    fn should_reject_log_key_when_not_32_bytes() {
        reject("base64:AAAA");
        reject("base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo11qY=");
    }

    #[test]
    fn should_reject_log_key_when_not_a_curve_point() {
        use base64::Engine as _;
        // Smallest y that is not the y-coordinate of any curve point.
        let bytes = (2u8..=255)
            .map(|y| {
                let mut b = [0u8; 32];
                b[0] = y;
                b
            })
            .find(|b| CheckpointVerifier::from_bytes(b).is_err())
            .expect("some small y is off the curve");
        let text = format!(
            "base64:{}",
            base64::engine::general_purpose::STANDARD.encode(bytes)
        );
        assert_eq!(parse_log_key(&text), Err(LogKeyError::NotEd25519));
    }

    #[test]
    fn should_map_key_mismatch_to_failed() {
        assert_eq!(
            CheckpointSignature::from_core(true, SignatureStatus::KeyMismatch),
            CheckpointSignature::Failed
        );
        assert_eq!(
            CheckpointSignature::from_core(true, SignatureStatus::Failed),
            CheckpointSignature::Failed
        );
    }

    #[test]
    fn should_map_core_status_to_one_status_per_case() {
        use CheckpointSignature as S;
        assert_eq!(S::from_core(true, SignatureStatus::Verified), S::Verified);
        assert_eq!(
            S::from_core(true, SignatureStatus::Skipped),
            S::NotCheckedStopped
        );
        assert_eq!(
            S::from_core(false, SignatureStatus::Skipped),
            S::NotCheckedNoKey
        );
        assert_eq!(S::NotCheckedNoKey.as_json_str(), "not_checked");
        assert_eq!(S::NotCheckedStopped.as_json_str(), "not_checked");
        assert_eq!(S::Verified.as_json_str(), "verified");
        assert_eq!(S::Failed.as_json_str(), "failed");
    }
}
