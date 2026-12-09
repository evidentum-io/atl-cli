//! The module's verdicts for receipts that need no network, through the same entry point the
//! browser uses.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code"
)]

mod common;

use atl_verify_wasm::{Machine, Outcome, Start};
use serde_json::Value;

fn run(id: &str, with_trust: bool, tweak: impl FnOnce(&mut Start)) -> Outcome {
    let sample = common::sample(id);
    let mut start = Start {
        file_sha256: common::sha256(&sample.source),
        receipt: sample.receipt,
        source_name: "source.bin".to_string(),
        receipt_name: "receipt.atl".to_string(),
        log_key: None,
        trust: with_trust.then(common::trust),
        online_now_secs: None,
    };
    tweak(&mut start);
    let mut machine = Machine::new(start);
    assert!(machine.poll(), "an offline run needs no responses");
    assert!(machine.take_requests().is_empty());
    machine.outcome().expect("finished").clone()
}

fn json(outcome: &Outcome) -> Value {
    serde_json::from_str(&outcome.json).expect("a JSON document")
}

#[test]
fn a_tsa_receipt_under_the_package_trust_is_valid() {
    let outcome = run("rd-tsa", true, |_| {});
    assert_eq!(outcome.exit_code, 0);
    let document = json(&outcome);
    assert_eq!(document["status"], "valid");
    assert_eq!(document["mode"], "offline");
    assert_eq!(document["source_file"], "source.bin");
    assert_eq!(document["receipt_file"], "receipt.atl");
    assert!(outcome.json.ends_with("}\n"), "the document is what the command prints");
}

#[test]
fn without_trust_material_the_same_receipt_is_untrusted() {
    let outcome = run("rd-tsa", false, |_| {});
    assert_eq!(outcome.exit_code, 3);
    assert_eq!(json(&outcome)["status"], "untrusted");
}

#[test]
fn a_receipt_without_anchors_is_untrusted() {
    let outcome = run("rd-lite", true, |_| {});
    assert_eq!(outcome.exit_code, 3);
    assert_eq!(json(&outcome)["reason_code"], "receipt_unanchored");
}

#[test]
fn another_file_is_invalid() {
    let outcome = run("rd-tsa", true, |start| start.file_sha256 = common::sha256(b"other"));
    assert_eq!(outcome.exit_code, 1);
    assert_eq!(json(&outcome)["reason_code"], "file_hash_mismatch");
}

#[test]
fn a_bitcoin_anchor_cannot_be_confirmed_offline() {
    let outcome = run("rd-full", true, |_| {});
    assert_eq!(outcome.exit_code, 3);
    assert_eq!(json(&outcome)["mode"], "offline");
}

#[test]
fn an_unreadable_receipt_is_an_error_without_a_verdict() {
    for bytes in [&b""[..], b"not json", b"{}", &[0xff, 0xfe][..]] {
        let outcome = run("rd-tsa", true, |start| start.receipt = bytes.to_vec());
        assert_eq!(outcome.exit_code, 2, "{bytes:?}");
        assert!(outcome.json.is_empty());
        assert!(!outcome.error.is_empty());
    }
}

#[test]
fn a_receipt_over_the_size_limit_is_refused_before_parsing() {
    let outcome = run("rd-tsa", true, |start| start.receipt = vec![b' '; 10 * 1024 * 1024 + 1]);
    assert_eq!(outcome.exit_code, 2);
    assert!(outcome.error.starts_with("File too large: receipt.atl"), "{}", outcome.error);
}

#[test]
fn a_hash_of_the_wrong_length_is_an_error_not_a_verdict() {
    for length in [0, 31, 33] {
        let outcome = run("rd-tsa", true, |start| start.file_sha256 = vec![0; length]);
        assert_eq!(outcome.exit_code, 2);
        assert!(outcome.json.is_empty());
        assert!(outcome.error.contains("32 bytes"), "{}", outcome.error);
    }
}

#[test]
fn broken_trust_material_is_an_error_not_a_verdict() {
    let outcome = run("rd-tsa", true, |start| {
        let mut files = atl_verify_wasm::TrustFiles::new();
        files.add_root("broken.pem".to_string(), b"-----BEGIN CERTIFICATE-----\nAAAA\n".to_vec());
        start.trust = Some(files);
    });
    assert_eq!(outcome.exit_code, 2);
    assert!(outcome.json.is_empty());
    assert!(outcome.error.contains("broken.pem"), "{}", outcome.error);
}

#[test]
fn a_tsa_only_receipt_asks_for_no_network_even_when_online_is_allowed() {
    let outcome = run("rd-tsa", true, |start| start.online_now_secs = Some(1_800_000_000));
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(json(&outcome)["mode"], "offline");
}

fn signing_key() -> String {
    std::fs::read_to_string(common::corpus().join("log-key/key.txt"))
        .expect("key")
        .trim()
        .to_string()
}

#[test]
fn a_checkpoint_signed_by_the_pinned_key_is_verified() {
    let outcome = run("log-key", true, |start| start.log_key = Some(signing_key()));
    let document = json(&outcome);
    assert_eq!(document["verification"]["checkpoint_signature"], "verified");
    assert!(document["verification"]["method"]["log_key_id"].is_string());
}

#[test]
fn without_a_pinned_key_the_signature_is_not_checked() {
    let outcome = run("log-key", true, |_| {});
    let document = json(&outcome);
    assert_eq!(document["verification"]["checkpoint_signature"], "not_checked");
    assert!(document["verification"]["method"]["log_key_id"].is_null());
}

#[test]
fn a_foreign_key_refutes_the_receipt() {
    let foreign = "base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=".to_string();
    let outcome = run("log-key", true, |start| start.log_key = Some(foreign));
    assert_eq!(outcome.exit_code, 1);
    assert_eq!(json(&outcome)["reason_code"], "checkpoint_signature_invalid");
}

#[test]
fn a_malformed_key_is_refused_with_the_text_of_the_command_line() {
    let outcome = run("log-key", true, |start| start.log_key = Some("base64:AAAA".to_string()));
    assert_eq!(outcome.exit_code, 2);
    assert!(outcome.json.is_empty());
    assert_eq!(
        outcome.error,
        "log key must be `base64:` followed by 44 characters (32 bytes, padded)"
    );
}
