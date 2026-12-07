//! Tampering with a receipt is refuted end to end: altered metadata, altered
//! proof, and a self-consistent forgery signed by another key.
//!
//! The `should_report_*` and `should_keep_*` tests check only the verdict
//! fields (status, reason code, exit code); the `should_*_profile_*` tests
//! check acceptance profile A, which also depends on the `method` report.
//! Both groups share the scenario builders below.

mod common;

use atl_core::{canonicalize_and_hash, compute_leaf_hash, hash_children};
use common::*;
use serde_json::{json, Value};

const DOC: &str = "document.pdf";

fn doc_receipt() -> std::path::PathBuf {
    test_data("receipts/valid/document.pdf.atl")
}

fn run_with_key(
    fx: &Fixture,
    source: &str,
    receipt: &std::path::Path,
    key: &ed25519_dalek::SigningKey,
) -> (i32, Value) {
    verify_single(
        &fx.source(source),
        receipt,
        &["--log-key", &flag_value(key)],
    )
}

type Scenario = (Fixture, std::path::PathBuf, ed25519_dalek::SigningKey);

fn altered_metadata() -> Scenario {
    let key = signing_key(7);
    let receipt = resigned(&doc_receipt(), &key, |j| {
        j["entry"]["metadata"] = json!({"owner": "mallory"});
    });
    let fx = Fixture::new();
    let path = fx.put(DOC, &receipt);
    (fx, path, key)
}

fn altered_metadata_and_hash() -> Scenario {
    let key = signing_key(7);
    let metadata = json!({"owner": "mallory"});
    let hash = canonicalize_and_hash(&metadata).unwrap();
    let receipt = resigned(&doc_receipt(), &key, |j| {
        j["entry"]["metadata"] = metadata.clone();
        j["entry"]["metadata_hash"] = sha_text(&hash).into();
    });
    let fx = Fixture::new();
    let path = fx.put(DOC, &receipt);
    (fx, path, key)
}

const FORGED_NAME: &str = "modified-document.pdf";

fn self_consistent_forgery() -> Scenario {
    let genuine = signing_key(7);
    let attacker = signing_key(9);
    let forged_source = test_data("files/modified-document.pdf");
    let payload = {
        use sha2::{Digest, Sha256};
        let digest: [u8; 32] = Sha256::digest(std::fs::read(&forged_source).unwrap()).into();
        digest
    };
    let metadata = json!({"owner": "mallory"});
    let metadata_hash = canonicalize_and_hash(&metadata).unwrap();
    let root = compute_leaf_hash(&payload, &metadata_hash);

    let mut forged = load_json(&doc_receipt());
    forged["entry"]["payload_hash"] = sha_text(&payload).into();
    forged["entry"]["metadata"] = metadata;
    forged["entry"]["metadata_hash"] = sha_text(&metadata_hash).into();
    set_root(&mut forged, &root);
    // The attacker signs but names the genuine log key.
    sign_checkpoint(&mut forged, &attacker, &genuine);
    forged["proof"]["checkpoint"]["key_id"] = key_id_of(&genuine).into();

    let fx = Fixture::new();
    let path = fx.put_from(&forged_source, FORGED_NAME, &forged);
    (fx, path, genuine)
}

fn genuine() -> Scenario {
    let key = signing_key(7);
    let receipt = resigned(&doc_receipt(), &key, |_| {});
    let fx = Fixture::new();
    let path = fx.put(DOC, &receipt);
    (fx, path, key)
}

/// A two-leaf receipt whose inclusion path is a single sibling hash.
fn two_leaf_receipt(key: &ed25519_dalek::SigningKey) -> Value {
    resigned(&doc_receipt(), key, |j| {
        let leaf = compute_leaf_hash(
            &hash32(j["entry"]["payload_hash"].as_str().unwrap()),
            &hash32(j["entry"]["metadata_hash"].as_str().unwrap()),
        );
        let sibling = compute_leaf_hash(&[1; 32], &[2; 32]);
        let root = hash_children(&leaf, &sibling);
        j["super_proof"] = Value::Null;
        j["proof"]["inclusion_path"] = json!([sha_text(&sibling)]);
        j["proof"]["tree_size"] = 2.into();
        j["proof"]["checkpoint"]["tree_size"] = 2.into();
        set_root(j, &root);
    })
}

/// The unaltered two-leaf receipt and the same receipt with one path element altered.
fn two_leaf_good_and_bad() -> (Scenario, Value) {
    let key = signing_key(7);
    let fx = Fixture::new();
    let good = two_leaf_receipt(&key);
    let path = fx.put(DOC, &good);
    let mut bad = good;
    bad["proof"]["inclusion_path"] = json!([sha_text(&[0xee; 32])]);
    ((fx, path, key), bad)
}

const LITE_NAME: &str = "testfile.txt";

fn lite(alter: impl FnOnce(&mut Value)) -> Scenario {
    let key = signing_key(7);
    let receipt = resigned(&real_data("receipt-lite.atl"), &key, alter);
    let fx = Fixture::new();
    let path = fx.put_from(&real_data(LITE_NAME), LITE_NAME, &receipt);
    (fx, path, key)
}

fn lite_single(sc: &Scenario) -> (i32, Value) {
    let (fx, path, key) = sc;
    verify_single(
        &fx.source(LITE_NAME),
        path,
        &["--offline", "--log-key", &flag_value(key)],
    )
}

fn single(sc: &Scenario, name: &str) -> (i32, Value) {
    let (fx, path, key) = sc;
    run_with_key(fx, name, path, key)
}

#[test]
fn should_report_metadata_hash_mismatch_when_metadata_altered() {
    let sc = altered_metadata();
    let (code, with_key) = single(&sc, DOC);
    assert_eq!(code, 1);
    assert_eq!(with_key["status"], "invalid");
    assert_eq!(with_key["reason_code"], "metadata_hash_mismatch");

    let (code, plain) = verify_single(&sc.0.source(DOC), &sc.1, &[]);
    assert_eq!(code, 1);
    assert_eq!(plain["status"], "invalid");
    assert_eq!(plain["reason_code"], "metadata_hash_mismatch");
}

#[test]
fn should_report_inclusion_invalid_when_metadata_and_hash_altered_together() {
    let (code, out) = single(&altered_metadata_and_hash(), DOC);
    assert_eq!(code, 1);
    assert_eq!(out["status"], "invalid");
    assert_eq!(out["reason_code"], "inclusion_proof_invalid");
}

#[test]
fn should_report_signature_invalid_for_self_consistent_forgery() {
    let (code, out) = single(&self_consistent_forgery(), FORGED_NAME);
    assert_eq!(code, 1);
    assert_eq!(out["status"], "invalid");
    assert_eq!(out["reason_code"], "checkpoint_signature_invalid");
    assert_eq!(out["verification"]["checkpoint_signature"], "failed");
}

#[test]
fn should_keep_signature_not_checked_without_log_key() {
    let sc = genuine();
    let (_, out) = verify_single(&sc.0.source(DOC), &sc.1, &[]);
    assert_eq!(out["verification"]["checkpoint_signature"], "not_checked");

    let (_, keyed) = single(&sc, DOC);
    assert_eq!(keyed["verification"]["checkpoint_signature"], "verified");
}

#[test]
fn should_report_inclusion_invalid_when_path_element_altered() {
    let (sc, bad) = two_leaf_good_and_bad();

    // The control: the unaltered two-leaf receipt is accepted by the proof.
    let (_, ok) = single(&sc, DOC);
    assert_eq!(ok["verification"]["proofs_valid"], true, "{ok}");
    assert_eq!(ok["verification"]["checkpoint_signature"], "verified");

    std::fs::write(&sc.1, serde_json::to_string_pretty(&bad).unwrap()).unwrap();
    let (code, out) = single(&sc, DOC);
    assert_eq!(code, 1);
    assert_eq!(out["status"], "invalid");
    assert_eq!(out["reason_code"], "inclusion_proof_invalid");
}

#[test]
fn should_keep_receipt_lite_verdicts_in_single_and_batch() {
    let sc = lite(|_| {});
    let (code, single) = lite_single(&sc);
    assert_eq!(code, 3);
    assert_eq!(single["status"], "untrusted");
    assert_eq!(single["reason_code"], "receipt_unanchored");

    let dir = sc.0.path_str();
    let (_, batch) = verify_batch(&dir, &dir, &["--offline", "--log-key", &flag_value(&sc.2)]);
    assert_eq!(batch["status"], "untrusted");
    assert_eq!(batch["reason_code"], "batch_items_untrusted");
    assert_eq!(batch["items"][0]["status"], "untrusted");
    assert_eq!(batch["items"][0]["reason_code"], "receipt_unanchored");
}

#[test]
fn should_report_metadata_hash_mismatch_on_receipt_lite_with_altered_metadata() {
    let sc = lite(|j| j["entry"]["metadata"]["customer_id"] = 2.into());
    let (code, out) = lite_single(&sc);
    assert_eq!(code, 1);
    assert_eq!(out["status"], "invalid");
    assert_eq!(out["reason_code"], "metadata_hash_mismatch");
}

#[test]
fn should_fail_profile_when_metadata_altered() {
    assert!(!profile_a(&single(&altered_metadata(), DOC).1));
}

#[test]
fn should_fail_profile_when_metadata_and_hash_altered_together() {
    assert!(!profile_a(&single(&altered_metadata_and_hash(), DOC).1));
}

#[test]
fn should_fail_profile_for_self_consistent_forgery() {
    assert!(!profile_a(
        &single(&self_consistent_forgery(), FORGED_NAME).1
    ));
}

#[test]
fn should_fail_profile_without_log_key_and_pass_with_it() {
    let sc = genuine();
    let (_, out) = verify_single(&sc.0.source(DOC), &sc.1, &[]);
    assert!(out["verification"]["method"]["log_key_id"].is_null());
    assert!(!profile_a(&out));

    assert!(profile_a(&single(&sc, DOC).1));
}

#[test]
fn should_fail_profile_when_path_element_altered() {
    let (sc, bad) = two_leaf_good_and_bad();
    assert!(profile_a(&single(&sc, DOC).1));
    std::fs::write(&sc.1, serde_json::to_string_pretty(&bad).unwrap()).unwrap();
    assert!(!profile_a(&single(&sc, DOC).1));
}

#[test]
fn should_accept_receipt_lite_under_profile_in_single_and_batch() {
    let sc = lite(|_| {});
    let (_, single) = lite_single(&sc);
    assert!(profile_a(&single), "{single}");

    let dir = sc.0.path_str();
    let (_, batch) = verify_batch(&dir, &dir, &["--offline", "--log-key", &flag_value(&sc.2)]);
    assert!(profile_a(&batch), "{batch}");
}

#[test]
fn should_fail_profile_on_receipt_lite_with_altered_metadata() {
    let sc = lite(|j| j["entry"]["metadata"]["customer_id"] = 2.into());
    assert!(!profile_a(&lite_single(&sc).1));
}
