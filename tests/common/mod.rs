//! Shared helpers for the signature-acceptance tests: fixed-seed signing,
//! receipt forging, running the CLI, and the strict-signature-acceptance
//! predicate (acceptance profile A) over the JSON report.

#![allow(
    dead_code,
    reason = "each test binary uses a different subset of these helpers"
)]

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use atl_core::{compute_key_id, Checkpoint};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use tempfile::TempDir;

/// Reason codes under which an `untrusted` item still meets the profile.
const LISTED_UNTRUSTED: [&str; 14] = [
    "receipt_unanchored",
    "anchor_quorum_unmet",
    "anchor_type_unsupported",
    "tsa_root_not_trusted",
    "tsa_chain_incomplete",
    "tsa_chain_indeterminate",
    "tsa_imprint_indeterminate",
    "tsa_timestamping_eku_not_checked",
    "cms_signature_indeterminate",
    "bitcoin_block_not_checked",
    "bitcoin_block_unavailable",
    "bitcoin_providers_disagree",
    "bitcoin_single_source_only",
    "bitcoin_claimed_time_unreadable",
];

pub fn test_data(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("test_data")
        .join(rel)
}

pub fn real_data(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("real-data")
        .join(name)
}

pub fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn flag_value(key: &SigningKey) -> String {
    format!("base64:{}", B64.encode(key.verifying_key().to_bytes()))
}

pub fn key_id_of(key: &SigningKey) -> String {
    format!(
        "sha256:{}",
        hex::encode(compute_key_id(&key.verifying_key().to_bytes()))
    )
}

pub fn hash32(text: &str) -> [u8; 32] {
    hex::decode(text.strip_prefix("sha256:").unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

pub fn sha_text(bytes: &[u8; 32]) -> String {
    format!("sha256:{}", hex::encode(bytes))
}

pub fn load_json(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Sign the receipt's checkpoint with `signer`, naming `claimed` as the key
/// that signed (the same key for a re-signed receipt, another for a forgery).
pub fn sign_checkpoint(json: &mut Value, signer: &SigningKey, claimed: &SigningKey) {
    let cp = &json["proof"]["checkpoint"];
    let key_id = compute_key_id(&claimed.verifying_key().to_bytes());
    let checkpoint = Checkpoint::new(
        hash32(cp["origin"].as_str().unwrap()),
        cp["tree_size"].as_u64().unwrap(),
        cp["timestamp"].as_u64().unwrap(),
        hash32(cp["root_hash"].as_str().unwrap()),
        [0; 64],
        key_id,
    );
    let signature = signer.sign(&checkpoint.to_bytes());
    json["proof"]["checkpoint"]["signature"] =
        format!("base64:{}", B64.encode(signature.to_bytes())).into();
    json["proof"]["checkpoint"]["key_id"] = key_id_of(claimed).into();
}

/// Re-sign a receipt file under `key`; `edit` runs before signing.
pub fn resigned(path: &Path, key: &SigningKey, edit: impl FnOnce(&mut Value)) -> Value {
    let mut json = load_json(path);
    edit(&mut json);
    sign_checkpoint(&mut json, key, key);
    json
}

/// Point both the proof and the checkpoint at `root` (single-leaf or any tree).
pub fn set_root(json: &mut Value, root: &[u8; 32]) {
    json["proof"]["root_hash"] = sha_text(root).into();
    json["proof"]["checkpoint"]["root_hash"] = sha_text(root).into();
}

/// A temporary directory holding source files and their receipts.
pub struct Fixture {
    pub dir: TempDir,
}

impl Fixture {
    pub fn new() -> Self {
        Self {
            dir: TempDir::new().unwrap(),
        }
    }

    /// Copy a bundled source file in and write its receipt next to it.
    pub fn put(&self, source: &str, receipt: &Value) -> PathBuf {
        self.put_from(&test_data(&format!("files/{source}")), source, receipt)
    }

    pub fn put_from(&self, from: &Path, name: &str, receipt: &Value) -> PathBuf {
        std::fs::copy(from, self.dir.path().join(name)).unwrap();
        let path = self.dir.path().join(format!("{name}.atl"));
        std::fs::write(&path, serde_json::to_string_pretty(receipt).unwrap()).unwrap();
        path
    }

    pub fn source(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn path_str(&self) -> String {
        self.dir.path().to_str().unwrap().to_string()
    }
}

/// Run the CLI with `--json`; returns the exit code and parsed stdout.
pub fn run_json(args: &[&str]) -> (i32, Value) {
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    let json = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (out.status.code().unwrap(), json)
}

pub fn verify_single(source: &Path, receipt: &Path, extra: &[&str]) -> (i32, Value) {
    let mut args = vec![
        "verify",
        source.to_str().unwrap(),
        receipt.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    run_json(&args)
}

pub fn verify_batch(source_dir: &str, receipt_dir: &str, extra: &[&str]) -> (i32, Value) {
    let mut args = vec!["verify", source_dir, receipt_dir];
    args.extend_from_slice(extra);
    run_json(&args)
}

fn untrusted_in_list(status: &Value, reason: &Value) -> bool {
    status == "untrusted"
        && reason
            .as_str()
            .is_some_and(|r| LISTED_UNTRUSTED.contains(&r))
}

/// Acceptance profile A (the single predicate of the acceptance rule): a batch report
/// (one with an `items` field) is judged item by item, anything else as a single report.
pub fn profile_a(json: &Value) -> bool {
    if json.get("items").is_some() {
        let Some(items) = json["items"].as_array() else {
            return false;
        };
        let top_ok = json["status"] == "valid"
            || (json["status"] == "untrusted" && json["reason_code"] == "batch_items_untrusted");
        return top_ok
            && !items.is_empty()
            && items.iter().all(|i| {
                status_accepted(&i["status"], &i["reason_code"])
                    && i["checkpoint_signature"] == "verified"
                    && i["proofs_valid"] == true
                    && i["file_hash_match"] == true
            });
    }
    let v = &json["verification"];
    status_accepted(&json["status"], &json["reason_code"])
        && v["checkpoint_signature"] == "verified"
        && v["proofs_valid"] == true
        && json["file_hash"]["match"] == true
        && v["method"]["log_key_id"].is_string()
}

fn status_accepted(status: &Value, reason: &Value) -> bool {
    *status == "valid" || untrusted_in_list(status, reason)
}
