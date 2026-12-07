//! Batch output keeps two different non-UTF-8 file names apart.
//!
//! Linux only: other filesystems refuse to create such names.

#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use assert_cmd::Command;
use atl_core::{compute_key_id, Checkpoint};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use tempfile::TempDir;

fn test_data(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("test_data")
        .join(rel)
}

fn hash32(text: &str) -> [u8; 32] {
    hex::decode(text.strip_prefix("sha256:").unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn signed_receipt(key: &SigningKey, corrupt: bool) -> String {
    let text = std::fs::read_to_string(test_data("receipts/valid/document.pdf.atl")).unwrap();
    let mut json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let cp = &json["proof"]["checkpoint"];
    let key_id = compute_key_id(&key.verifying_key().to_bytes());
    let checkpoint = Checkpoint::new(
        hash32(cp["origin"].as_str().unwrap()),
        cp["tree_size"].as_u64().unwrap(),
        cp["timestamp"].as_u64().unwrap(),
        hash32(cp["root_hash"].as_str().unwrap()),
        [0; 64],
        key_id,
    );
    let mut sig = key.sign(&checkpoint.to_bytes()).to_bytes();
    if corrupt {
        sig[10] ^= 0x01;
    }
    json["proof"]["checkpoint"]["signature"] = format!("base64:{}", B64.encode(sig)).into();
    json["proof"]["checkpoint"]["key_id"] = format!("sha256:{}", hex::encode(key_id)).into();
    serde_json::to_string_pretty(&json).unwrap()
}

#[test]
fn should_keep_distinct_non_utf8_names_apart_in_batch_json() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let dir = TempDir::new().unwrap();
    let good = OsString::from_vec(b"doc\xff.pdf".to_vec());
    let bad = OsString::from_vec(b"doc\xfe.pdf".to_vec());
    for (name, corrupt) in [(&good, false), (&bad, true)] {
        std::fs::copy(test_data("files/document.pdf"), dir.path().join(name)).unwrap();
        let mut receipt = name.clone();
        receipt.push(".atl");
        std::fs::write(dir.path().join(receipt), signed_receipt(&key, corrupt)).unwrap();
    }

    let flag = format!("base64:{}", B64.encode(key.verifying_key().to_bytes()));
    let d = dir.path().to_str().unwrap();
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .args(["verify", d, d, "--log-key", &flag, "--json"])
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let items = json["items"].as_array().unwrap();
    let find = |name: &str| {
        items
            .iter()
            .find(|i| i["file"] == name)
            .unwrap_or_else(|| panic!("no item {name}: {json}"))
    };

    let good_item = find("<bytes/646f63ff2e706466>");
    let bad_item = find("<bytes/646f63fe2e706466>");
    assert_eq!(good_item["checkpoint_signature"], "verified");
    assert_eq!(bad_item["checkpoint_signature"], "failed");
    assert_eq!(good_item["receipt"], "<bytes/646f63ff2e7064662e61746c>");
    assert_eq!(bad_item["receipt"], "<bytes/646f63fe2e7064662e61746c>");
}
