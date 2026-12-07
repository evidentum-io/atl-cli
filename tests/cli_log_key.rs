//! `--log-key`: checkpoint-signature verification under a pinned key.
//!
//! The bundled Receipt-Lites carry a placeholder signature, so each test
//! re-signs one under a fixed seed (no network, no clock) and writes it to a
//! temporary directory next to the original source file.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use atl_core::{compute_key_id, Checkpoint};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use predicates::prelude::*;
use tempfile::TempDir;

fn test_data(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("test_data")
        .join(rel)
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn flag_value(key: &SigningKey) -> String {
    format!("base64:{}", B64.encode(key.verifying_key().to_bytes()))
}

fn hash32(text: &str) -> [u8; 32] {
    let bytes = hex::decode(text.strip_prefix("sha256:").unwrap()).unwrap();
    bytes.try_into().unwrap()
}

/// Re-sign a bundled receipt under `key`; `edit` may alter the JSON after
/// signing (to corrupt the signature, for example).
fn signed_receipt(
    name: &str,
    key: &SigningKey,
    edit: impl FnOnce(&mut serde_json::Value),
) -> String {
    signed_receipt_at(&test_data(&format!("receipts/valid/{name}")), key, edit)
}

/// [`signed_receipt`] for a receipt at an arbitrary path.
fn signed_receipt_at(
    path: &Path,
    key: &SigningKey,
    edit: impl FnOnce(&mut serde_json::Value),
) -> String {
    let text = std::fs::read_to_string(path).unwrap();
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
    let signature = key.sign(&checkpoint.to_bytes());
    json["proof"]["checkpoint"]["signature"] =
        format!("base64:{}", B64.encode(signature.to_bytes())).into();
    json["proof"]["checkpoint"]["key_id"] = format!("sha256:{}", hex::encode(key_id)).into();
    edit(&mut json);
    serde_json::to_string_pretty(&json).unwrap()
}

/// Flip one byte of the signature.
fn corrupt_signature(json: &mut serde_json::Value) {
    let sig = json["proof"]["checkpoint"]["signature"].as_str().unwrap();
    let mut bytes = B64.decode(sig.strip_prefix("base64:").unwrap()).unwrap();
    bytes[10] ^= 0x01;
    json["proof"]["checkpoint"]["signature"] = format!("base64:{}", B64.encode(bytes)).into();
}

struct Fixture {
    dir: TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self {
            dir: TempDir::new().unwrap(),
        }
    }

    fn put(&self, source: &str, receipt_json: &str) -> PathBuf {
        std::fs::copy(
            test_data(&format!("files/{source}")),
            self.dir.path().join(source),
        )
        .unwrap();
        let receipt = self.dir.path().join(format!("{source}.atl"));
        std::fs::write(&receipt, receipt_json).unwrap();
        receipt
    }

    fn source(&self, source: &str) -> PathBuf {
        self.dir.path().join(source)
    }
}

fn run(args: &[&str]) -> (i32, serde_json::Value) {
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    let json = serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
    (out.status.code().unwrap(), json)
}

fn verify_json(source: &Path, receipt: &Path, extra: &[&str]) -> (i32, serde_json::Value) {
    let mut args = vec![
        "verify",
        source.to_str().unwrap(),
        receipt.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    run(&args)
}

#[test]
fn should_report_verified_when_key_matches() {
    let key = signing_key(7);
    let fx = Fixture::new();
    let receipt = fx.put(
        "document.pdf",
        &signed_receipt("document.pdf.atl", &key, |_| {}),
    );
    let source = fx.source("document.pdf");

    let (plain_code, plain) = verify_json(&source, &receipt, &[]);
    let flag = flag_value(&key);
    let (code, with_key) = verify_json(&source, &receipt, &["--log-key", &flag]);

    assert_eq!(with_key["verification"]["checkpoint_signature"], "verified");
    assert_eq!(plain["verification"]["checkpoint_signature"], "not_checked");
    assert_eq!(code, plain_code);
    assert_eq!(with_key["status"], plain["status"]);
    assert_eq!(with_key["reason_code"], plain["reason_code"]);
}

#[test]
fn should_report_failed_when_signature_byte_altered() {
    let key = signing_key(7);
    let fx = Fixture::new();
    let receipt = fx.put(
        "document.pdf",
        &signed_receipt("document.pdf.atl", &key, corrupt_signature),
    );
    let flag = flag_value(&key);
    let (code, json) = verify_json(&fx.source("document.pdf"), &receipt, &["--log-key", &flag]);

    assert_eq!(code, 1);
    assert_eq!(json["status"], "invalid");
    assert_eq!(json["reason_code"], "checkpoint_signature_invalid");
    assert_eq!(json["verification"]["checkpoint_signature"], "failed");
}

#[test]
fn should_report_failed_when_key_is_another_key() {
    let fx = Fixture::new();
    let receipt = fx.put(
        "document.pdf",
        &signed_receipt("document.pdf.atl", &signing_key(7), |_| {}),
    );
    let flag = flag_value(&signing_key(8));
    let (code, json) = verify_json(&fx.source("document.pdf"), &receipt, &["--log-key", &flag]);

    assert_eq!(code, 1);
    assert_eq!(json["status"], "invalid");
    assert_eq!(json["reason_code"], "checkpoint_signature_invalid");
    assert_eq!(json["verification"]["checkpoint_signature"], "failed");
}

#[test]
fn should_report_failed_when_key_id_is_uppercase_hex_of_the_pinned_key() {
    // The same 32 bytes under a different spelling: the signature is valid
    // and the core accepts it, but the receipt's `key_id` string is not the
    // canonical `sha256:<lowercase hex>` of the pinned key.
    let key = signing_key(7);
    let fx = Fixture::new();
    let receipt = fx.put(
        "document.pdf",
        &signed_receipt("document.pdf.atl", &key, |json| {
            let id = json["proof"]["checkpoint"]["key_id"].as_str().unwrap();
            let upper = format!("sha256:{}", id["sha256:".len()..].to_uppercase());
            json["proof"]["checkpoint"]["key_id"] = upper.into();
        }),
    );
    let flag = flag_value(&key);
    let (code, json) = verify_json(&fx.source("document.pdf"), &receipt, &["--log-key", &flag]);

    assert_eq!(code, 1);
    assert_eq!(json["status"], "invalid");
    assert_eq!(json["reason_code"], "checkpoint_signature_invalid");
    assert_eq!(json["verification"]["checkpoint_signature"], "failed");
}

#[test]
fn should_keep_file_hash_reason_first_when_source_differs_and_signature_fails() {
    let fx = Fixture::new();
    let receipt = fx.put(
        "document.pdf",
        &signed_receipt("document.pdf.atl", &signing_key(7), |_| {}),
    );
    let flag = flag_value(&signing_key(8));
    let modified = test_data("files/modified-document.pdf");
    let (code, json) = verify_json(&modified, &receipt, &["--log-key", &flag]);

    assert_eq!(code, 1);
    assert_eq!(json["reason_code"], "file_hash_mismatch");
    assert!(json["verification"].is_null());
}

#[test]
fn should_report_not_checked_when_core_stops_before_signature() {
    let key = signing_key(7);
    let fx = Fixture::new();
    let receipt = fx.put(
        "document.pdf",
        &signed_receipt("document.pdf.atl", &key, |json| {
            json["proof"]["checkpoint"]["root_hash"] = format!("sha256:{}", "11".repeat(32)).into();
        }),
    );
    let flag = flag_value(&key);
    let (code, json) = verify_json(&fx.source("document.pdf"), &receipt, &["--log-key", &flag]);

    assert_eq!(code, 1);
    assert_eq!(json["reason_code"], "checkpoint_root_hash_mismatch");
    assert_eq!(json["verification"]["checkpoint_signature"], "not_checked");
}

#[test]
fn should_print_one_signature_line_in_human_output() {
    let key = signing_key(7);
    let flag = flag_value(&key);
    let fx = Fixture::new();
    let good = fx.put(
        "document.pdf",
        &signed_receipt("document.pdf.atl", &key, |_| {}),
    );
    let bad = fx.put(
        "contract.pdf",
        &signed_receipt("contract.pdf.atl", &key, corrupt_signature),
    );
    let stopped = fx.dir.path().join("stopped.pdf.atl");
    std::fs::write(
        &stopped,
        signed_receipt("document.pdf.atl", &key, |json| {
            json["proof"]["checkpoint"]["root_hash"] = format!("sha256:{}", "11".repeat(32)).into();
        }),
    )
    .unwrap();
    std::fs::copy(test_data("files/document.pdf"), fx.source("stopped.pdf")).unwrap();

    let human = |source: &str, receipt: &Path, extra: &[&str]| -> String {
        let out = Command::cargo_bin("atl-cli")
            .unwrap()
            .args([
                "verify",
                fx.source(source).to_str().unwrap(),
                receipt.to_str().unwrap(),
            ])
            .args(extra)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };

    let text = human("document.pdf", &good, &["--log-key", &flag]);
    assert_eq!(text.matches("Checkpoint signature:").count(), 1);
    assert!(text.contains("Checkpoint signature: verified"));

    let text = human("contract.pdf", &bad, &["--log-key", &flag]);
    assert_eq!(text.matches("Checkpoint signature:").count(), 1);
    assert!(text.contains("Checkpoint signature: FAILED (does not verify under --log-key)"));

    let text = human("document.pdf", &good, &[]);
    assert_eq!(text.matches("Checkpoint signature:").count(), 1);
    assert!(text.contains("Checkpoint signature: not checked (no --log-key)"));

    let text = human("stopped.pdf", &stopped, &["--log-key", &flag]);
    assert_eq!(text.matches("Checkpoint signature:").count(), 1);
    assert!(text.contains(
        "Checkpoint signature: not checked (verification stopped before signature check)"
    ));
}

#[test]
fn should_apply_one_key_to_every_receipt_in_a_batch() {
    let key = signing_key(7);
    let flag = flag_value(&key);
    let fx = Fixture::new();
    fx.put(
        "document.pdf",
        &signed_receipt("document.pdf.atl", &key, |_| {}),
    );
    fx.put(
        "contract.pdf",
        &signed_receipt("contract.pdf.atl", &key, corrupt_signature),
    );
    std::fs::write(fx.dir.path().join("orphan.txt"), b"x").unwrap();

    let dir = fx.dir.path().to_str().unwrap();
    let (code, json) = run(&["verify", dir, dir, "--log-key", &flag]);
    assert_eq!(code, 1);

    let items = json["items"].as_array().unwrap();
    let find = |name: &str| items.iter().find(|i| i["file"] == name).unwrap();
    assert_eq!(find("document.pdf")["checkpoint_signature"], "verified");
    assert_eq!(find("document.pdf")["status"], "untrusted");
    assert_eq!(find("contract.pdf")["checkpoint_signature"], "failed");
    assert_eq!(find("contract.pdf")["status"], "invalid");
    assert_eq!(
        find("contract.pdf")["reason_code"],
        "checkpoint_signature_invalid"
    );
    assert!(find("orphan.txt")["checkpoint_signature"].is_null());

    let (_, plain) = run(&["verify", dir, dir]);
    for item in plain["items"].as_array().unwrap() {
        match item["status"].as_str().unwrap() {
            "no_receipt" | "no_source" | "error" => assert!(item["checkpoint_signature"].is_null()),
            _ => assert_eq!(item["checkpoint_signature"], "not_checked"),
        }
    }
}

fn assert_rejected(value: &str) {
    // Source and receipt do not exist: only an argument error can win, and
    // it must name the flag.
    Command::cargo_bin("atl-cli")
        .unwrap()
        .args(["verify", "/nonexistent/source", "/nonexistent/receipt.atl"])
        .arg(format!("--log-key={value}"))
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--log-key"));
}

const GOOD: &str = "base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

#[test]
fn should_reject_every_malformed_log_key_with_exit_2() {
    for value in [
        "BASE64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
        " base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
        "base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n",
        "base64:11qYAYKxCrfVS/7Ty WQHOg7hcvPapiMlrwIaaPcHURo=",
        "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "-----BEGIN PUBLIC KEY-----",
        "base64:11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
        "base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        "base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURp=",
        "",
        "base64:",
        "base64:11qYАYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
        "/tmp/log.key",
        "{\"key\":\"base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\"}",
        "base64:AAAA",
    ] {
        assert_rejected(value);
    }
}

#[test]
fn should_reject_log_key_when_not_a_curve_point() {
    let bytes = (2u8..=255)
        .map(|y| {
            let mut b = [0u8; 32];
            b[0] = y;
            b
        })
        .find(|b| atl_core::CheckpointVerifier::from_bytes(b).is_err())
        .unwrap();
    assert_rejected(&format!("base64:{}", B64.encode(bytes)));
}

#[test]
fn should_reject_log_key_when_flag_repeated() {
    Command::cargo_bin("atl-cli")
        .unwrap()
        .args(["verify", "/nonexistent/source", "/nonexistent/receipt.atl"])
        .args(["--log-key", GOOD, "--log-key", GOOD])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--log-key"));
}

#[cfg(unix)]
#[test]
fn should_reject_log_key_when_not_utf8() {
    use std::os::unix::ffi::OsStrExt as _;
    let value = std::ffi::OsStr::from_bytes(b"base64:\xff\xfe");
    Command::cargo_bin("atl-cli")
        .unwrap()
        .args(["verify", "/nonexistent/source", "/nonexistent/receipt.atl"])
        .arg("--log-key")
        .arg(value)
        .assert()
        .code(2);
}

fn human_output(args: &[&str]) -> (i32, String) {
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}

#[test]
fn should_print_signature_line_when_source_hash_mismatches() {
    let key = signing_key(7);
    let flag = flag_value(&key);
    let fx = Fixture::new();
    let receipt = fx.put(
        "document.pdf",
        &signed_receipt("document.pdf.atl", &key, |_| {}),
    );
    let modified = fx.dir.path().join("modified-document.pdf");
    std::fs::copy(test_data("files/modified-document.pdf"), &modified).unwrap();
    let (m, r) = (modified.to_str().unwrap(), receipt.to_str().unwrap());

    let (code, text) = human_output(&["verify", m, r, "--log-key", &flag]);
    assert_eq!(code, 1);
    assert_eq!(text.matches("Checkpoint signature:").count(), 1);
    assert!(text.contains("Checkpoint signature: verified"));

    let (code, text) = human_output(&["verify", m, r]);
    assert_eq!(code, 1);
    assert_eq!(text.matches("Checkpoint signature:").count(), 1);
    assert!(text.contains("Checkpoint signature: not checked (no --log-key)"));
}

#[test]
fn should_not_claim_untrusted_when_signature_failed_on_unanchored_receipt() {
    let fx = Fixture::new();
    let receipt = fx.put(
        "document.pdf",
        &signed_receipt("document.pdf.atl", &signing_key(7), |_| {}),
    );
    let flag = flag_value(&signing_key(8));
    let (code, text) = human_output(&[
        "verify",
        fx.source("document.pdf").to_str().unwrap(),
        receipt.to_str().unwrap(),
        "--log-key",
        &flag,
    ]);
    assert_eq!(code, 1);
    assert!(text.contains("Checkpoint signature: FAILED"));
    assert!(!text.contains("untrusted (exit 3)"));
    assert!(!text.contains("internal consistency"));
}

/// Three Receipt-Fulls from one log instance; the third fails its checkpoint
/// signature and so is left out of the §5.4.3 comparison. The consistency
/// block must speak only of the two that were compared.
#[test]
fn should_not_claim_all_provided_receipts_when_one_is_excluded_from_comparison() {
    let key = signing_key(7);
    let flag = flag_value(&key);
    let dir = TempDir::new().unwrap();
    let base = test_data("batch/consistent");
    for n in 1..=3 {
        let name = format!("doc{n}.pdf");
        std::fs::copy(base.join("files").join(&name), dir.path().join(&name)).unwrap();
        let signed = signed_receipt_at(
            &base.join("receipts").join(format!("{name}.atl")),
            &key,
            |json| {
                if n == 3 {
                    corrupt_signature(json);
                }
            },
        );
        std::fs::write(dir.path().join(format!("{name}.atl")), signed).unwrap();
    }
    let path = dir.path().to_str().unwrap();
    let (_, text) = human_output(&["verify", path, path, "--log-key", &flag, "--offline"]);
    assert!(text.contains("Log Consistency: "), "{text}");
    assert!(text.contains("VERIFIED (2 receipts)"), "{text}");
    assert!(!text.contains("All provided receipts"), "{text}");
    assert!(text.contains("All 2 compared receipts"), "{text}");
}
