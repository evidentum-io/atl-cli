#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code"
)]

use super::*;
use atl_core::ots::{BITCOIN_TAG, OtsError, PENDING_TAG};

const WIDE: [u8; 5] = [0x81, 0x80, 0x80, 0x80, 0x10]; // 4294967297
const OWN: u64 = 4_294_967_290;

fn header(version: &[u8]) -> Vec<u8> {
    let mut proof = MAGIC.to_vec();
    proof.extend_from_slice(version);
    proof.push(0x08);
    proof.extend_from_slice(&[7; 32]);
    proof
}

fn rendered(proof: &[u8]) -> Option<Rendered> {
    let plan = inspect(proof);
    (!plan.edits.is_empty()).then(|| render(proof, &plan, OWN))
}

#[test]
fn the_placeholder_texts_are_the_ones_atl_core_prints() {
    // This host reads usize on 64 bits, which is what atl-cli does.
    let version = OtsError::UnsupportedVersion(4_294_967_297).to_string();
    assert!(version.contains(&version_phrase(4_294_967_297)), "{version}");
    let operand = OtsError::InvalidLength { min: 1, max: MAX_OP_LENGTH, actual: 4_294_967_297 };
    assert!(operand.to_string().contains(&length_phrase(MAX_OP_LENGTH, 1, 4_294_967_297).1));
    let uri = OtsError::InvalidLength { min: 1, max: MAX_URI_LEN, actual: 4_294_967_297 };
    assert!(uri.to_string().contains(&length_phrase(MAX_URI_LEN, 1, 4_294_967_297).1));
}

#[test]
fn a_version_beyond_32_bits_is_replaced_by_the_anchors_own_number_and_named() {
    let proof = header(&WIDE);
    let (fixed, phrase) = rendered(&proof).expect("rewritten");
    let mut expected = MAGIC.to_vec();
    expected.extend_from_slice(&canonical(OWN));
    expected.extend_from_slice(&proof[MAGIC.len() + WIDE.len()..]);
    assert_eq!(fixed, expected);
    let (placeholder, truth) = phrase.expect("phrase");
    assert_eq!(placeholder, version_phrase(OWN));
    assert_eq!(truth, version_phrase(4_294_967_297));
}

#[test]
fn the_largest_64_bit_version_is_named_in_full() {
    let max = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
    let (_, phrase) = rendered(&header(&max)).expect("rewritten");
    assert_eq!(phrase.expect("phrase").1, version_phrase(u64::MAX));
}

#[test]
fn an_operand_length_beyond_32_bits_is_replaced_and_named() {
    let mut proof = header(&[0x01]);
    proof.push(0xf0);
    proof.extend_from_slice(&WIDE);
    proof.extend_from_slice(&[1, 2, 3]);
    let (fixed, phrase) = rendered(&proof).expect("rewritten");
    assert!(fixed.windows(canonical(OWN).len()).any(|w| w == canonical(OWN)));
    assert_eq!(phrase.expect("phrase").1, length_phrase(MAX_OP_LENGTH, OWN, 4_294_967_297).1);
}

#[test]
fn a_pending_uri_length_beyond_32_bits_is_replaced_and_named() {
    let mut proof = header(&[0x01]);
    proof.push(0x00);
    proof.extend_from_slice(PENDING_TAG);
    proof.extend_from_slice(&WIDE);
    let (_, phrase) = rendered(&proof).expect("rewritten");
    assert_eq!(phrase.expect("phrase").1, length_phrase(MAX_URI_LEN, OWN, 4_294_967_297).1);
}

#[test]
fn a_payload_length_beyond_32_bits_becomes_one_past_the_end_and_names_nothing() {
    let mut proof = header(&[0x01]);
    proof.push(0x00);
    proof.extend_from_slice(BITCOIN_TAG);
    let at = proof.len();
    proof.extend_from_slice(&WIDE);
    proof.extend_from_slice(&[9, 9]);
    let (fixed, phrase) = rendered(&proof).expect("rewritten");
    assert!(phrase.is_none());
    assert_eq!(fixed[..at], proof[..at]);
    // Two bytes follow the length, so the claimed length is three.
    assert_eq!(fixed[at..], [3, 9, 9]);
}

#[test]
fn what_both_widths_read_alike_is_left_alone() {
    let mut proof = header(&[0x01]);
    proof.extend_from_slice(&[0xf0, 0x03, 1, 2, 3, 0x08, 0x00]);
    proof.extend_from_slice(BITCOIN_TAG);
    proof.extend_from_slice(&[0x03, 0xa0, 0xb1, 0x38]);
    assert!(inspect(&proof).edits.is_empty());
    assert!(inspect(b"not a proof").edits.is_empty());
    assert!(inspect(&MAGIC[..10]).edits.is_empty());
}

#[test]
fn a_wide_integer_after_an_earlier_error_is_not_reached() {
    // An unknown operation comes first: both widths stop there.
    let mut proof = header(&[0x01]);
    proof.push(0x99);
    proof.extend_from_slice(&WIDE);
    assert!(inspect(&proof).edits.is_empty());
}

#[test]
fn an_integer_that_is_u32_max_exactly_is_read_alike_and_is_not_touched() {
    let max = [0xff, 0xff, 0xff, 0xff, 0x0f];
    let plan = inspect(&header(&max));
    assert!(plan.edits.is_empty());
    assert_eq!(plan.seen, [NARROW_MAX]);
}

fn chain(ops: &[u8], height: u64) -> Vec<u8> {
    let mut proof = header(&[0x01]);
    proof.extend_from_slice(ops);
    proof.push(0x00);
    proof.extend_from_slice(BITCOIN_TAG);
    proof.push(0x01);
    proof.push(u8::try_from(height).unwrap());
    proof
}

const ROOT: [u8; 32] = [7; 32];
/// An operation that gives a 32-byte output, then one that makes it 33.
const HASHED: [u8; 1] = [0x08];
const APPEND: [u8; 3] = [0xf0, 0x01, 0xaa];

#[test]
fn a_chain_that_ends_in_a_digest_of_another_length_is_flawed() {
    let appended = chain(&[HASHED.as_slice(), APPEND.as_slice()].concat(), 5);
    assert_eq!(terminal_flaw(&appended, 5, &ROOT), Some(33));
    // A hash operation after it brings it back to 32 bytes: sound.
    let rehashed = chain(&[HASHED.as_slice(), APPEND.as_slice(), HASHED.as_slice()].concat(), 5);
    assert_eq!(terminal_flaw(&rehashed, 5, &ROOT), None);
    // The selected attestation is the one that names the claimed height.
    assert_eq!(terminal_flaw(&appended, 6, &ROOT), None);
    // No operation at all: the start digest itself, 32 bytes.
    assert_eq!(terminal_flaw(&chain(&[], 5), 5, &ROOT), None);
}

#[test]
fn atl_core_is_left_to_report_what_it_reports_before_it_compares() {
    let appended = chain(&[HASHED.as_slice(), APPEND.as_slice()].concat(), 5);
    // A proof that starts from another root: atl-core stops at the start digest.
    assert_eq!(terminal_flaw(&appended, 5, &[8; 32]), None);
    // No 32-byte output before the attestation: atl-core reports the empty path.
    assert_eq!(terminal_flaw(&chain(&APPEND, 5), 5, &ROOT), None);
}

#[test]
fn the_carrier_is_refused_by_atl_core_at_its_number() {
    let error = DetachedTimestampFile::from_bytes(&carrier(OWN)).unwrap_err().to_string();
    assert!(error.contains(&version_phrase(OWN)), "{error}");
}

#[test]
fn an_integer_of_2_to_the_64_or_more_is_an_overflow_even_when_the_low_bits_are_sound() {
    // 1, then eight zero groups, then 2 at bit 63: the 2 is lost on both widths and the integer
    // reads as 1.
    let mut version = vec![0x81];
    version.extend_from_slice(&[0x80; 8]);
    version.push(0x02);
    let read = leb(&version, 0).unwrap();
    assert_eq!((read.wide, read.narrow, read.overflow), (1, 1, true));
    assert!(inspect(&header(&version)).rejects().is_some());
    // The largest 64-bit integer is not one, and neither is zero padding.
    assert!(
        !leb(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01], 0).unwrap().overflow
    );
    assert!(
        !leb(&[0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00], 0)
            .unwrap()
            .overflow
    );
    // An overflow after an earlier error is not reached.
    let mut proof = header(&[0x01]);
    proof.push(0x99);
    proof.extend_from_slice(&version);
    assert!(inspect(&proof).rejects().is_none());
}

#[test]
fn an_attestation_payload_longer_than_the_proof_is_cut_to_one_past_the_end() {
    // 2^31 + 5 fits 32 bits, and is more than a 32-bit instance can reserve.
    let claim = canonical(0x8000_0005);
    let mut proof = header(&[0x01]);
    proof.push(0x00);
    proof.extend_from_slice(BITCOIN_TAG);
    let at = proof.len();
    proof.extend_from_slice(&claim);
    proof.extend_from_slice(&[9, 9]);
    let plan = inspect(&proof);
    let (fixed, phrase) = render(&proof, &plan, OWN);
    assert!(phrase.is_none());
    assert_eq!(fixed[..at], proof[..at]);
    assert_eq!(fixed[at..], [3, 9, 9]);
}

fn result_with(error: &str) -> AnchorVerificationResult {
    AnchorVerificationResult {
        anchor_type: "bitcoin_ots".to_string(),
        verdict: atl_cli_logic::verify::anchor::AnchorVerdict::Invalid(
            atl_cli_logic::verify::verdict::ReasonCode::BitcoinOtsProofInvalid,
        ),
        timestamp_nanos: None,
        error: Some(error.to_string()),
        details: atl_cli_logic::verify::anchor::AnchorDetails::Unknown,
    }
}

#[test]
fn the_true_number_goes_back_into_the_anchor_it_was_rewritten_for_and_no_other() {
    let repair = Repair {
        receipt: None,
        phrases: vec![(0, ("got 4294967290".to_string(), "got 4294967297".to_string()))],
    };
    let mut results =
        [result_with("bad: got 4294967290 bytes"), result_with("bad: got 4294967290 bytes")];
    repair.apply(&mut results);
    assert_eq!(results[0].error.as_deref(), Some("bad: got 4294967297 bytes"));
    // The second anchor was not rewritten; what it says is what the receipt gave it.
    assert_eq!(results[1].error.as_deref(), Some("bad: got 4294967290 bytes"));
}

#[test]
fn a_height_is_a_complete_64_bit_integer_or_the_anchor_is_rejected() {
    use super::walk::is_height;
    assert!(is_height(&[0xa0, 0xb1, 0x38]));
    assert!(is_height(&[0x00]));
    assert!(is_height(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]));
    // Without its last byte, followed by another, empty, or past bit 63.
    assert!(!is_height(&[0xa0, 0xb1, 0xb8]));
    assert!(!is_height(&[0xa0, 0xb1, 0x38, 0x00]));
    assert!(!is_height(&[]));
    assert!(!is_height(&[0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]));
}

#[test]
fn a_pending_uri_that_is_not_a_uri_ends_the_walk_before_an_overflow_behind_it() {
    let mut proof = header(&[0x01]);
    proof.extend_from_slice(&[0xff, 0x00]);
    proof.extend_from_slice(PENDING_TAG);
    proof.extend_from_slice(&[0x01, 0x21]);
    proof.extend_from_slice(&[0xf0, 0x81]);
    proof.extend_from_slice(&[0x80; 8]);
    proof.push(0x02);
    assert!(inspect(&proof).rejects().is_none());
    // The same fork with a URI that is one: the overflow is reached.
    let mut proof = header(&[0x01]);
    proof.extend_from_slice(&[0xff, 0x00]);
    proof.extend_from_slice(PENDING_TAG);
    proof.extend_from_slice(&[0x01, b'a']);
    proof.extend_from_slice(&[0xf0, 0x81]);
    proof.extend_from_slice(&[0x80; 8]);
    proof.push(0x02);
    assert!(inspect(&proof).rejects().is_some());
}

fn with_pending_uri(uri_len: usize) -> Vec<u8> {
    let uri = vec![b'a'; uri_len];
    let inner = canonical(u64::try_from(uri_len).unwrap());
    let mut proof = header(&[0x01]);
    proof.extend_from_slice(&[0xff, 0x00]);
    proof.extend_from_slice(PENDING_TAG);
    proof.extend_from_slice(&canonical(u64::try_from(inner.len() + uri_len).unwrap()));
    proof.extend_from_slice(&inner);
    proof.extend_from_slice(&uri);
    proof.push(0x00);
    proof.extend_from_slice(BITCOIN_TAG);
    proof.extend_from_slice(&[0x01, 0x05]);
    proof
}

#[test]
fn a_pending_uri_of_the_greatest_length_is_read_with_its_length_in_front() {
    for uri_len in [999, 1000] {
        let plan = inspect(&with_pending_uri(uri_len));
        assert!(plan.complete, "{uri_len}");
        assert!(plan.edits.iter().any(|edit| matches!(edit.change, Change::PendingVarbytes)));
        let proof = with_pending_uri(uri_len);
        let (fixed, _) = render(&proof, &plan, 0);
        assert!(inspect(&fixed).complete);
        assert!(fixed.len() < proof.len(), "the inner length is dropped");
    }
    // One byte more is more than the format allows for a URI.
    let plan = inspect(&with_pending_uri(1001));
    assert!(!plan.complete);
    assert!(plan.edits.is_empty());
}

#[test]
fn a_chain_that_would_grow_a_digest_past_the_format_limit_is_refused_before_it_is_run() {
    let hexlified = |times: usize| chain(&[HASHED.as_slice(), &vec![0xf3; times]].concat(), 5);
    // 32 bytes doubled seven times is 4096: the limit itself.
    assert!(inspect(&hexlified(2)).rejects().is_none());
    assert!(inspect(&hexlified(7)).rejects().is_none());
    assert!(matches!(inspect(&hexlified(8)).rejects(), Some(Rejection::Oversize)));
    // Forty doublings is more than any memory: the walk never runs the operations.
    assert!(matches!(inspect(&hexlified(40)).rejects(), Some(Rejection::Oversize)));
}
