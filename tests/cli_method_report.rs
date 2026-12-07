//! The verification method in the report: `verification.method`,
//! `items[].method`, `items[].proofs_valid` and the human-readable lines.

mod common;

use assert_cmd::Command;
use common::*;
use serde_json::{json, Value};

fn signed_fixture(key: &ed25519_dalek::SigningKey) -> Fixture {
    let fx = Fixture::new();
    for name in ["document.pdf", "contract.pdf"] {
        let receipt = resigned(
            &test_data(&format!("receipts/valid/{name}.atl")),
            key,
            |_| {},
        );
        fx.put(name, &receipt);
    }
    fx
}

fn expected_method(spec_version: &str, key_id: Value) -> Value {
    json!({
        "receipt_spec_version": spec_version,
        "signature_algorithm": "ed25519",
        "rules": "atl-2.0.0",
        "log_key_id": key_id,
        "verifier": format!("atl-cli/{}", env!("CARGO_PKG_VERSION")),
    })
}

#[test]
fn should_report_method_with_and_without_key_in_single_mode() {
    let key = signing_key(7);
    let fx = signed_fixture(&key);
    let receipt = fx.dir.path().join("document.pdf.atl");

    let (_, plain) = verify_single(&fx.source("document.pdf"), &receipt, &[]);
    assert_eq!(
        plain["verification"]["method"],
        expected_method("2.0.0", Value::Null)
    );

    let (_, keyed) = verify_single(
        &fx.source("document.pdf"),
        &receipt,
        &["--log-key", &flag_value(&key)],
    );
    assert_eq!(
        keyed["verification"]["method"],
        expected_method("2.0.0", key_id_of(&key).into())
    );
}

#[test]
fn should_echo_declared_spec_version() {
    let key = signing_key(7);
    let fx = signed_fixture(&key);
    let receipt = fx.dir.path().join("document.pdf.atl");
    let (_, out) = verify_single(&fx.source("document.pdf"), &receipt, &[]);
    assert_eq!(
        out["verification"]["method"]["receipt_spec_version"],
        "2.0.0"
    );
}

#[test]
fn should_report_null_verification_when_file_hash_differs() {
    let key = signing_key(7);
    let fx = signed_fixture(&key);
    let receipt = fx.dir.path().join("document.pdf.atl");
    let modified = test_data("files/modified-document.pdf");
    let (code, out) = verify_single(&modified, &receipt, &[]);
    assert_eq!(code, 1);
    assert!(out["verification"].is_null());
}

#[test]
fn should_report_method_and_proofs_valid_per_batch_item() {
    let key = signing_key(7);
    let fx = signed_fixture(&key);
    std::fs::write(fx.dir.path().join("orphan.txt"), b"x").unwrap();
    // One item whose file hash does not match its receipt.
    let altered = fx.dir.path().join("contract.pdf");
    std::fs::write(&altered, b"changed").unwrap();

    let dir = fx.path_str();
    let flag = flag_value(&key);
    let (_, batch) = verify_batch(&dir, &dir, &["--log-key", &flag]);
    let items = batch["items"].as_array().unwrap();
    let find = |name: &str| items.iter().find(|i| i["file"] == name).unwrap();

    let doc = find("document.pdf");
    assert_eq!(
        doc["method"],
        expected_method("2.0.0", key_id_of(&key).into())
    );
    let receipt = fx.dir.path().join("document.pdf.atl");
    let (_, single) = verify_single(&fx.source("document.pdf"), &receipt, &["--log-key", &flag]);
    assert_eq!(doc["proofs_valid"], single["verification"]["proofs_valid"]);
    assert_eq!(doc["proofs_valid"], true);

    // Hash mismatch: a result exists, so proofs_valid is a boolean.
    let contract = find("contract.pdf");
    assert_eq!(contract["file_hash_match"], false);
    assert_eq!(contract["proofs_valid"], true);
    assert!(contract["method"].is_object());

    let orphan = find("orphan.txt");
    assert!(orphan["proofs_valid"].is_null());
    assert!(orphan["method"].is_null());
    assert!(orphan.as_object().unwrap().contains_key("method"));
    assert!(orphan.as_object().unwrap().contains_key("proofs_valid"));
}

#[test]
fn should_print_method_lines_after_signature_line() {
    let key = signing_key(7);
    let fx = signed_fixture(&key);
    let receipt = fx.dir.path().join("document.pdf.atl");
    let human = |extra: &[&str]| -> String {
        let out = Command::cargo_bin("atl-cli")
            .unwrap()
            .args([
                "verify",
                fx.source("document.pdf").to_str().unwrap(),
                receipt.to_str().unwrap(),
            ])
            .args(extra)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let version = env!("CARGO_PKG_VERSION");
    let method_line = format!(
        "Verification method: ATL receipt 2.0.0 (declared), Ed25519 per ATL 2.0.0, atl-cli {version}"
    );

    let keyed = human(&["--log-key", &flag_value(&key)]);
    let lines: Vec<&str> = keyed.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.starts_with("Checkpoint signature:"))
        .unwrap();
    assert!(lines[at + 1].starts_with("Verification method: ATL receipt 2.0.0 (declared)"));
    assert_eq!(lines[at + 1], method_line);
    assert_eq!(
        lines[at + 2],
        format!(
            "Log key: {} (compare with the fingerprint the log operator publishes outside its API)",
            key_id_of(&key)
        )
    );

    let plain = human(&[]);
    assert_eq!(plain.matches("Verification method:").count(), 1);
    assert!(!plain.contains("Log key:"));
}

#[test]
fn should_apply_profile_to_batches() {
    let key = signing_key(7);
    let flag = flag_value(&key);

    // All items correct.
    let fx = signed_fixture(&key);
    let dir = fx.path_str();
    let (_, ok) = verify_batch(&dir, &dir, &["--log-key", &flag]);
    assert!(profile_a_batch(&ok), "{ok}");

    // Mixed: one item with altered metadata.
    let bad = resigned(&test_data("receipts/valid/contract.pdf.atl"), &key, |j| {
        j["entry"]["metadata"] = json!({"owner": "mallory"});
    });
    let mixed = signed_fixture(&key);
    mixed.put("contract.pdf", &bad);
    let dir = mixed.path_str();
    let (code, out) = verify_batch(&dir, &dir, &["--log-key", &flag]);
    assert_eq!(code, 1);
    assert!(!profile_a_batch(&out));

    // An item without a receipt.
    let orphan = signed_fixture(&key);
    std::fs::write(orphan.dir.path().join("orphan.txt"), b"x").unwrap();
    let dir = orphan.path_str();
    let (_, out) = verify_batch(&dir, &dir, &["--log-key", &flag]);
    assert!(!profile_a_batch(&out));

    // An empty directory.
    let empty = Fixture::new();
    let dir = empty.path_str();
    let (_, out) = verify_batch(&dir, &dir, &["--log-key", &flag]);
    assert!(!profile_a_batch(&out));

    // Without a key nothing passes.
    let fx = signed_fixture(&key);
    let dir = fx.path_str();
    let (_, out) = verify_batch(&dir, &dir, &[]);
    assert!(!profile_a_batch(&out));
}
