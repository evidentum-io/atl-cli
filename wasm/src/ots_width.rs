//! Integers in an `OpenTimestamps` proof, read as `atl-cli` reads them.
//!
//! `atl-core` decodes the LEB128 integers of a proof (the version, the length of an operation's
//! operand, the length of an attestation's payload) into `usize`. `atl-cli` runs on 64 bits; this
//! module runs on 32. A proof whose integer does not fit 32 bits is read by the two differently:
//! the high bits are lost here, `4294967297` becomes `1`, and a corrupted proof is read as the
//! sound one it was made from. The result then is not `atl-cli`'s, and may be a false `VALID`.
//!
//! Every Bitcoin anchor of the parsed receipt is therefore read, by its index, with 64-bit
//! arithmetic along the grammar `atl-core` decodes, and where the two readings differ the anchor's
//! proof is replaced, in a rebuilt receipt that `atl-core` then examines, by one that reads alike
//! on both widths:
//!
//! - a value that fits 32 bits but is spelled so that the 32-bit reading differs is rewritten in
//!   its canonical spelling;
//! - a version or an operand or URI length beyond 32 bits becomes a number of this anchor's own
//!   that every such site rejects with the error `atl-cli` raises for the true value. That error
//!   text names the number, so the rendered result has the true number put back
//!   ([`Repair::apply`]); each anchor's number is its own and occurs in no other anchor's text;
//! - a payload length beyond 32 bits becomes one just past the end of the proof, which fails with
//!   the end-of-data error `atl-cli` meets after reading the same bytes.
//!
//! Binding the anchor to the receipt comes first in `atl-core`, before any proof is decoded, so an
//! anchor that does not bind (a foreign one, say) is refuted exactly as `atl-cli` refutes it.
//! Anything that does not parse is left alone: it fails the same way at the same place on both
//! widths.

use atl_cli_logic::error::CliError;
use atl_cli_logic::verify::anchor::AnchorVerificationResult;
use atl_core::ots::{
    Attestation, DetachedTimestampFile, MAGIC, MAX_OP_LENGTH, MAX_URI_LEN, Step, StepData,
};
use atl_core::{Receipt, ReceiptAnchor};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

/// `(as the 32-bit reading prints it, as the 64-bit reading prints it)`.
type Phrase = (String, String);
/// A rewritten proof and the phrase to restore, if it has one.
type Rendered = (Vec<u8>, Option<Phrase>);

/// The largest integer both widths read alike.
const NARROW_MAX: u64 = 4_294_967_295;

mod walk;
use walk::{Change, Plan, Site, canonical, inspect, leb};

/// The anchors that were rewritten, and what to put back in their results.
#[derive(Debug, Default)]
pub struct Repair {
    /// The receipt with the affected proofs replaced; `None` when nothing needed it.
    pub receipt: Option<Receipt>,
    /// By anchor index: `(as the 32-bit reading prints it, as the 64-bit reading prints it)`.
    phrases: Vec<(usize, Phrase)>,
}

impl Repair {
    /// Put the true numbers back into the results of the anchors that were rewritten, before
    /// anything is rendered: only the `error` of the anchor the rewriting was made for is touched,
    /// and the renderer carries the corrected text to every field it belongs in.
    pub fn apply(&self, results: &mut [AnchorVerificationResult]) {
        for (index, (placeholder, truth)) in &self.phrases {
            if let Some(error) = results.get_mut(*index).and_then(|result| result.error.as_mut()) {
                *error = error.replace(placeholder.as_str(), truth);
            }
        }
    }
}

fn length_phrase(max: usize, placeholder: u64, truth: u64) -> Phrase {
    (
        format!("invalid length: expected 1..{max} bytes, got {placeholder}"),
        format!("invalid length: expected 1..{max} bytes, got {truth}"),
    )
}

fn version_phrase(value: u64) -> String {
    format!("unsupported OTS version: {value} (only")
}

/// The proof with the plan applied; `placeholder` is this anchor's own number.
fn render(proof: &[u8], plan: &Plan, placeholder: u64) -> Rendered {
    let mut out = Vec::with_capacity(proof.len());
    let mut phrase = None;
    let mut from = 0;
    for edit in &plan.edits {
        out.extend_from_slice(proof.get(from..edit.start).unwrap_or_default());
        match edit.change {
            Change::Spelling(value) => out.extend_from_slice(&canonical(value)),
            Change::Overflow | Change::BadHeight | Change::Oversize => {}
            Change::PendingVarbytes => {
                // The outer length, then the URI with its own length: keep the URI alone.
                let payload_start = leb(proof, edit.start).map_or(edit.end, |read| read.end);
                let payload = proof.get(payload_start..edit.end).unwrap_or_default();
                let uri_start = leb(payload, 0).map_or(0, |read| read.end);
                let uri = payload.get(uri_start..).unwrap_or_default();
                out.extend_from_slice(&canonical(u64::try_from(uri.len()).unwrap_or(0)));
                out.extend_from_slice(uri);
            }
            Change::PastTheEnd => {
                let rest = proof.len().saturating_sub(edit.end);
                out.extend_from_slice(&canonical(
                    u64::try_from(rest).unwrap_or(0).saturating_add(1),
                ));
            }
            Change::Placeholder(site, truth) => {
                out.extend_from_slice(&canonical(placeholder));
                phrase = Some(match site {
                    Site::Version => (version_phrase(placeholder), version_phrase(truth)),
                    Site::UriLength => length_phrase(MAX_URI_LEN, placeholder, truth),
                    Site::OperandLength | Site::PayloadLength => {
                        length_phrase(MAX_OP_LENGTH, placeholder, truth)
                    }
                });
            }
        }
        from = edit.end;
    }
    out.extend_from_slice(proof.get(from..).unwrap_or_default());
    (out, phrase)
}

/// Why an anchor's proof is rejected here although `atl-cli` 0.11.1 reads it.
enum Rejection {
    /// The selected Bitcoin attestation ends in a digest of this length, not 32 bytes.
    Digest(usize),
    /// An integer of the proof is 2^64 or more.
    Overflow,
    /// The height inside a Bitcoin attestation is not a complete 64-bit integer.
    Height,
    /// An operation of the proof produces a digest longer than the format allows.
    Oversize,
}

impl Rejection {
    /// The text the result carries for it.
    fn phrase(&self) -> String {
        match self {
            Self::Digest(len) => format!(
                "the proof's selected Bitcoin attestation ends in a digest of {len} bytes, not the \
                 32-byte Merkle root of a block; atl-core would compare an earlier digest instead \
                 and accept it, and this module does not"
            ),
            Self::Overflow => {
                "an integer of the proof is 2^64 or more; atl-core would read it with \
                 its high bits dropped and accept the proof, and this module does not"
                    .to_string()
            }
            Self::Oversize => format!(
                "an operation of the proof produces a digest of more than {MAX_OP_LENGTH} bytes, \
                 the most the OpenTimestamps format allows; atl-core would compute it and accept \
                 the proof, and this module does not"
            ),
            Self::Height => "the height of a Bitcoin attestation of the proof is not a complete \
                 64-bit integer (it is 2^64 or more, lacks its last byte or is followed by other \
                 bytes); atl-core would read it anyway and accept the proof, and this module does \
                 not"
            .to_string(),
        }
    }
}

/// The length of the digest the proof's selected Bitcoin attestation really ends in, when that is
/// not the 32 bytes of a block's Merkle root.
///
/// `atl-core` keeps only the 32-byte outputs of a proof's operations and compares the last of those
/// with the block's Merkle root. A proof whose chain ends in an output of another length (an
/// operation added before the attestation) is compared by the output *before* it, and `atl-cli`
/// 0.11.1 accepts it. The selected attestation is the first one that names the receipt's claimed
/// height, as in `atl-core`.
///
/// It is looked for only where `atl-core` would get as far as comparing: the proof starts from the
/// receipt's own root (otherwise `atl-core` stops at the start digest) and an earlier 32-byte
/// output exists on the way to the attestation (otherwise `atl-core` reports the empty path).
fn terminal_flaw(proof: &[u8], claimed_height: u64, root: &[u8; 32]) -> Option<usize> {
    fn first_named(step: &Step, claimed: u64, earlier: bool) -> Option<(usize, bool)> {
        let earlier = earlier || (matches!(step.data, StepData::Op(_)) && step.output.len() == 32);
        match &step.data {
            StepData::Attestation(Attestation::Bitcoin { height }) if *height == claimed => {
                Some((step.output.len(), earlier))
            }
            _ => step.next.iter().find_map(|next| first_named(next, claimed, earlier)),
        }
    }
    let file = DetachedTimestampFile::from_bytes(proof).ok()?;
    if file.timestamp.start_digest != root {
        return None;
    }
    first_named(&file.timestamp.first_step, claimed_height, false)
        .filter(|(len, earlier)| *earlier && *len != 32)
        .map(|(len, _)| len)
}

/// A proof `atl-core` rejects at its first integer, with the anchor's own number in the message.
fn carrier(placeholder: u64) -> Vec<u8> {
    let mut proof = MAGIC.to_vec();
    proof.extend_from_slice(&canonical(placeholder));
    proof
}

/// One anchor whose proof is replaced.
struct Replacement {
    index: usize,
    prefixed: bool,
    proof: Vec<u8>,
    plan: Plan,
    rejection: Option<Rejection>,
}

fn decode(ots_proof: &str) -> Option<Vec<u8>> {
    // The decoding `atl-core` does: an optional `base64:` prefix, then standard base64.
    STANDARD.decode(ots_proof.strip_prefix("base64:").unwrap_or(ots_proof)).ok()
}

/// A `sha256:<64 hex>` hash.
fn hash_of(text: &str) -> Option<[u8; 32]> {
    <[u8; 32]>::try_from(hex::decode(text.strip_prefix("sha256:")?).ok()?).ok()
}

/// The receipt's own Super-Tree root, which an anchor's proof must start from.
fn super_root(receipt: &Receipt) -> Option<[u8; 32]> {
    hash_of(&receipt.super_proof()?.super_root)
}

/// Every run of decimal digits of `text` that is a `u64`.
fn digit_runs(text: &str) -> Vec<u64> {
    text.split(|c: char| !c.is_ascii_digit()).filter_map(|run| run.parse().ok()).collect()
}

/// Examine every Bitcoin proof of `receipt`, by anchor index.
///
/// # Errors
///
/// [`CliError::ReceiptParseError`] when the receipt cannot be rebuilt with the replaced proofs.
pub fn repair(receipt: &Receipt) -> Result<Repair, CliError> {
    let Some(root) = super_root(receipt) else { return Ok(Repair::default()) };
    let mut replacements = Vec::new();
    // Numbers a placeholder must not be: those a proof reads, and every number written anywhere in
    // the receipt, because `atl-cli` quotes parts of a receipt in its diagnostics and a quoted
    // phrase must never be taken for a placeholder.
    let mut taken: Vec<u64> =
        serde_json::to_string(receipt).map(|text| digit_runs(&text)).unwrap_or_default();
    for (index, anchor) in receipt.anchors().iter().enumerate() {
        let ReceiptAnchor::BitcoinOts {
            ots_proof, bitcoin_block_height, target, target_hash, ..
        } = anchor
        else {
            continue;
        };
        // `atl-core` binds an anchor to the receipt before it reads the proof: another target, or
        // another hash than the receipt's own, refutes the anchor there. Nothing of the proof of
        // such an anchor is read here either, so what the proof holds cannot matter.
        if target != "super_root" || hash_of(target_hash) != Some(root) {
            continue;
        }
        let Some(proof) = decode(ots_proof) else { continue };
        let plan = inspect(&proof);
        taken.extend(&plan.seen);
        let rejection = if let Some(rejection) = plan.rejects() {
            Some(rejection)
        } else if plan.complete || !plan.edits.is_empty() {
            // The flaw is looked for in the proof as `atl-core` will read it, integers settled;
            // and only in a proof that is whole, so that reading it all is safe on any width.
            let readable =
                if plan.edits.is_empty() { None } else { Some(render(&proof, &plan, 0).0) };
            let bytes = readable.as_deref().unwrap_or(&proof);
            let whole = plan.complete || inspect(bytes).complete;
            whole
                .then(|| terminal_flaw(bytes, *bitcoin_block_height, &root))
                .flatten()
                .map(Rejection::Digest)
        } else {
            None
        };
        if !plan.edits.is_empty() || rejection.is_some() {
            replacements.push(Replacement {
                index,
                prefixed: ots_proof.starts_with("base64:"),
                proof,
                plan,
                rejection,
            });
        }
    }
    if replacements.is_empty() {
        return Ok(Repair::default());
    }

    // Each replaced anchor gets a number of its own, one no proof of the receipt reads as an
    // integer, so that no placeholder can stand for, or be mistaken for, another anchor's number.
    let mut next = NARROW_MAX;
    let mut value =
        serde_json::to_value(receipt).map_err(|e| CliError::ReceiptParseError(e.to_string()))?;
    let mut phrases = Vec::new();
    for replacement in &replacements {
        let mut own = || {
            while taken.contains(&next) {
                next = next.saturating_sub(1);
            }
            taken.push(next);
            next
        };
        let fixed = if let Some(rejection) = &replacement.rejection {
            let placeholder = own();
            phrases.push((replacement.index, (version_phrase(placeholder), rejection.phrase())));
            carrier(placeholder)
        } else {
            let placeholder = if needs_placeholder(&replacement.plan) { own() } else { 0 };
            let (fixed, phrase) = render(&replacement.proof, &replacement.plan, placeholder);
            phrases.extend(phrase.map(|phrase| (replacement.index, phrase)));
            fixed
        };
        let text = format!(
            "{}{}",
            if replacement.prefixed { "base64:" } else { "" },
            STANDARD.encode(fixed)
        );
        if let Some(slot) = value
            .get_mut("anchors")
            .and_then(|anchors| anchors.get_mut(replacement.index))
            .and_then(|anchor| anchor.get_mut("ots_proof"))
        {
            *slot = Value::String(text);
        }
    }
    let rebuilt = Receipt::from_json(&value.to_string())
        .map_err(|e| CliError::ReceiptParseError(e.to_string()))?;
    Ok(Repair { receipt: Some(rebuilt), phrases })
}

fn needs_placeholder(plan: &Plan) -> bool {
    plan.edits.iter().any(|edit| matches!(edit.change, Change::Placeholder(..)))
}

#[cfg(test)]
mod tests;
