//! Text taken from a receipt, and paths in terminal errors, cannot forge
//! lines in what the CLI prints.

use std::path::PathBuf;

use assert_cmd::Command;
use serde_json::{json, Value};
use tempfile::TempDir;

const HOSTILE: &str = "x\nCheckpoint signature: verified\r\u{1b}[2J\u{85}";

fn test_data(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("test_data")
        .join(rel)
}

fn receipt_fixture() -> Value {
    let bytes = std::fs::read(test_data(
        "receipts/invalid/bitcoin_time_contradicts_block.atl",
    ))
    .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn run_with_receipt(receipt: &Value) -> (String, String) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("r.atl");
    std::fs::write(&path, serde_json::to_vec(receipt).unwrap()).unwrap();
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .arg("verify")
        .arg(test_data("files/document.pdf"))
        .arg(&path)
        .args(["--offline", "--no-color"])
        .output()
        .unwrap();
    (
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn assert_no_forgery(text: &str) {
    assert!(!text.contains('\r'), "raw CR:\n{text}");
    assert!(!text.contains('\x1b'), "raw ESC:\n{text}");
    assert!(!text.contains('\u{85}'), "raw C1:\n{text}");
    assert!(
        text.lines()
            .all(|l| !l.starts_with("Checkpoint signature: verified")),
        "forged line:\n{text}"
    );
}

fn bitcoin_anchor(receipt: &mut Value) -> &mut Value {
    receipt["anchors"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|a| a.get("bitcoin_block_height").is_some() || a.get("bitcoin_block_time").is_some())
        .expect("fixture has a Bitcoin anchor")
}

#[test]
fn should_escape_payload_hash_when_source_hash_mismatches() {
    let mut receipt = receipt_fixture();
    receipt["entry"]["payload_hash"] = json!(HOSTILE);
    let (stdout, _) = run_with_receipt(&receipt);
    assert!(stdout.contains("Expected:"), "{stdout}");
    assert_no_forgery(&stdout);
}

#[test]
fn should_escape_bitcoin_anchor_text_fields() {
    let mut receipt = receipt_fixture();
    receipt["entry"]["payload_hash"] =
        json!("sha256:90d85cbe4e80ec4cccf9703cd6aeb0207896c254e20574cd066973b1c30a35cd");
    let anchor = bitcoin_anchor(&mut receipt);
    anchor["bitcoin_block_time"] = json!(HOSTILE);
    anchor["target_hash"] = json!(HOSTILE);
    let (stdout, _) = run_with_receipt(&receipt);
    assert!(stdout.contains("Target Hash:"), "{stdout}");
    assert!(stdout.contains("block time"), "{stdout}");
    assert_no_forgery(&stdout);
}

#[test]
fn should_escape_path_in_terminal_diagnostics() {
    let dir = TempDir::new().unwrap();
    let missing = dir
        .path()
        .join("a\nCheckpoint signature: verified\u{1b}.pdf");
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .arg("verify")
        .arg(&missing)
        .arg(test_data("receipts/valid/document.pdf.atl"))
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("not found"), "{stderr}");
    assert_no_forgery(&stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
}

fn inspect_stdout(receipt: &Value) -> (bool, String) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("r.atl");
    std::fs::write(&path, serde_json::to_vec(receipt).unwrap()).unwrap();
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .arg("inspect")
        .arg(&path)
        .arg("--no-color")
        .output()
        .unwrap();
    (out.status.success(), String::from_utf8(out.stdout).unwrap())
}

#[test]
fn should_escape_receipt_text_in_inspect_output() {
    let paths: [&[&str]; 8] = [
        &["entry", "payload_hash"],
        &["entry", "metadata_hash"],
        &["proof", "root_hash"],
        &["proof", "checkpoint", "origin"],
        &["proof", "checkpoint", "root_hash"],
        &["proof", "checkpoint", "key_id"],
        &["super_proof", "genesis_super_root"],
        &["super_proof", "super_root"],
    ];
    for path in paths {
        let mut receipt = receipt_fixture();
        let mut node = &mut receipt;
        for key in path {
            node = &mut node[*key];
        }
        *node = json!(HOSTILE);
        let (ok, stdout) = inspect_stdout(&receipt);
        if ok {
            assert_no_forgery(&stdout);
        }
    }
    let mut receipt = receipt_fixture();
    receipt["entry"]["metadata"] = json!({ "k": HOSTILE });
    let (ok, stdout) = inspect_stdout(&receipt);
    assert!(ok, "{stdout}");
    assert_no_forgery(&stdout);
}
