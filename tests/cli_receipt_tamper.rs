//! Tampering with a receipt is refuted end to end: altered metadata, altered
//! proof, and a self-consistent forgery signed by another key.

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

#[test]
fn should_report_metadata_hash_mismatch_when_metadata_altered() {
    let key = signing_key(7);
    let receipt = resigned(&doc_receipt(), &key, |j| {
        j["entry"]["metadata"] = json!({"owner": "mallory"});
    });
    let fx = Fixture::new();
    let path = fx.put(DOC, &receipt);

    let (code, with_key) = run_with_key(&fx, DOC, &path, &key);
    assert_eq!(code, 1);
    assert_eq!(with_key["status"], "invalid");
    assert_eq!(with_key["reason_code"], "metadata_hash_mismatch");
    assert!(!profile_a_single(&with_key));

    let (code, plain) = verify_single(&fx.source(DOC), &path, &[]);
    assert_eq!(code, 1);
    assert_eq!(plain["status"], "invalid");
    assert_eq!(plain["reason_code"], "metadata_hash_mismatch");
}

#[test]
fn should_report_inclusion_invalid_when_metadata_and_hash_altered_together() {
    let key = signing_key(7);
    let metadata = json!({"owner": "mallory"});
    let hash = canonicalize_and_hash(&metadata).unwrap();
    let receipt = resigned(&doc_receipt(), &key, |j| {
        j["entry"]["metadata"] = metadata.clone();
        j["entry"]["metadata_hash"] = sha_text(&hash).into();
    });
    let fx = Fixture::new();
    let path = fx.put(DOC, &receipt);

    let (code, out) = run_with_key(&fx, DOC, &path, &key);
    assert_eq!(code, 1);
    assert_eq!(out["status"], "invalid");
    assert_eq!(out["reason_code"], "inclusion_proof_invalid");
    assert!(!profile_a_single(&out));
}

#[test]
fn should_report_signature_invalid_for_self_consistent_forgery() {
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
    let name = "modified-document.pdf";
    let path = fx.put_from(&forged_source, name, &forged);

    let (code, out) = run_with_key(&fx, name, &path, &genuine);
    assert_eq!(code, 1);
    assert_eq!(out["status"], "invalid");
    assert_eq!(out["reason_code"], "checkpoint_signature_invalid");
    assert_eq!(out["verification"]["checkpoint_signature"], "failed");
    assert!(!profile_a_single(&out));
}

#[test]
fn should_not_pass_profile_without_log_key() {
    let key = signing_key(7);
    let receipt = resigned(&doc_receipt(), &key, |_| {});
    let fx = Fixture::new();
    let path = fx.put(DOC, &receipt);

    let (_, out) = verify_single(&fx.source(DOC), &path, &[]);
    assert_eq!(out["verification"]["checkpoint_signature"], "not_checked");
    assert!(out["verification"]["method"]["log_key_id"].is_null());
    assert!(!profile_a_single(&out));

    let (_, keyed) = run_with_key(&fx, DOC, &path, &key);
    assert_eq!(keyed["verification"]["checkpoint_signature"], "verified");
    assert!(profile_a_single(&keyed));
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

#[test]
fn should_report_inclusion_invalid_when_path_element_altered() {
    let key = signing_key(7);
    let fx = Fixture::new();

    // The control: the unaltered two-leaf receipt is accepted by the proof.
    let good = two_leaf_receipt(&key);
    let path = fx.put(DOC, &good);
    let (_, ok) = run_with_key(&fx, DOC, &path, &key);
    assert_eq!(ok["verification"]["proofs_valid"], true, "{ok}");
    assert_eq!(ok["verification"]["checkpoint_signature"], "verified");

    // One path element altered, signature re-made over the same root.
    let mut bad = good;
    bad["proof"]["inclusion_path"] = json!([sha_text(&[0xee; 32])]);
    std::fs::write(&path, serde_json::to_string_pretty(&bad).unwrap()).unwrap();
    let (code, out) = run_with_key(&fx, DOC, &path, &key);
    assert_eq!(code, 1);
    assert_eq!(out["status"], "invalid");
    assert_eq!(out["reason_code"], "inclusion_proof_invalid");
    assert!(!profile_a_single(&out));
}

#[test]
fn should_accept_receipt_lite_under_profile_in_single_and_batch() {
    let key = signing_key(7);
    let receipt = resigned(&real_data("receipt-lite.atl"), &key, |_| {});
    let fx = Fixture::new();
    let path = fx.put_from(&real_data("testfile.txt"), "testfile.txt", &receipt);
    let flag = flag_value(&key);

    let (code, single) = verify_single(
        &fx.source("testfile.txt"),
        &path,
        &["--offline", "--log-key", &flag],
    );
    assert_eq!(code, 3);
    assert_eq!(single["status"], "untrusted");
    assert_eq!(single["reason_code"], "receipt_unanchored");
    assert!(profile_a_single(&single), "{single}");

    let dir = fx.path_str();
    let (_, batch) = verify_batch(&dir, &dir, &["--offline", "--log-key", &flag]);
    assert_eq!(batch["status"], "untrusted");
    assert_eq!(batch["reason_code"], "batch_items_untrusted");
    assert_eq!(batch["items"][0]["status"], "untrusted");
    assert_eq!(batch["items"][0]["reason_code"], "receipt_unanchored");
    assert!(profile_a_batch(&batch), "{batch}");
}

#[test]
fn should_report_metadata_hash_mismatch_on_receipt_lite_with_altered_metadata() {
    let key = signing_key(7);
    let receipt = resigned(&real_data("receipt-lite.atl"), &key, |j| {
        j["entry"]["metadata"]["customer_id"] = 2.into();
    });
    let fx = Fixture::new();
    let path = fx.put_from(&real_data("testfile.txt"), "testfile.txt", &receipt);

    let (code, out) = verify_single(
        &fx.source("testfile.txt"),
        &path,
        &["--offline", "--log-key", &flag_value(&key)],
    );
    assert_eq!(code, 1);
    assert_eq!(out["status"], "invalid");
    assert_eq!(out["reason_code"], "metadata_hash_mismatch");
    assert!(!profile_a_single(&out));
}
