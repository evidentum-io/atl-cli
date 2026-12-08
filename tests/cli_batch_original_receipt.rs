//! Batch mode pairs a file `X` with `X.atl` and with `X.original.atl`.

use assert_cmd::Command;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const CONSISTENT: &str = "test_data/batch/consistent";

fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel)
}

/// `s` (sources) and `r` (receipts) copied from the consistent batch.
fn consistent_batch() -> TempDir {
    let dir = TempDir::new().unwrap();
    for (from, to) in [("files", "s"), ("receipts", "r")] {
        std::fs::create_dir(dir.path().join(to)).unwrap();
        for entry in std::fs::read_dir(fixture(CONSISTENT).join(from)).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), dir.path().join(to).join(entry.file_name())).unwrap();
        }
    }
    dir
}

fn run(source: &Path, receipts: &Path, json: bool) -> (i32, String, String) {
    let mut cmd = Command::cargo_bin("atl-cli").unwrap();
    if json {
        cmd.arg("--json");
    }
    let output = cmd
        .arg("verify")
        .arg(source)
        .arg(receipts)
        .assert()
        .get_output()
        .clone();
    (
        output.status.code().unwrap(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn run_json(source: &Path, receipts: &Path) -> (i32, serde_json::Value) {
    let (code, stdout, _) = run(source, receipts, true);
    (code, serde_json::from_str(&stdout).unwrap())
}

#[test]
fn should_verify_original_receipt_like_plain_receipt() {
    let dir = consistent_batch();
    let (plain_code, mut plain) = run_json(&dir.path().join("s"), &dir.path().join("r"));

    for entry in std::fs::read_dir(dir.path().join("r")).unwrap() {
        let path = entry.unwrap().path();
        let stem = path.file_stem().unwrap().to_str().unwrap().to_string();
        std::fs::rename(&path, path.with_file_name(format!("{stem}.original.atl"))).unwrap();
    }
    let (code, mut original) = run_json(&dir.path().join("s"), &dir.path().join("r"));

    assert_eq!(code, plain_code);
    assert_eq!(original["summary"]["unmatched"], 0, "{original}");
    for (json, suffix) in [(&mut plain, ".atl"), (&mut original, ".original.atl")] {
        // Receipts are named after the file, in either form.
        for item in json["items"].as_array_mut().unwrap() {
            let expected = format!("{}{suffix}", item["file"].as_str().unwrap());
            assert_eq!(item["receipt"], expected.as_str());
            item["receipt"] = serde_json::Value::Null;
        }
        json["receipt_dir"] = serde_json::Value::Null;
    }
    assert_eq!(plain, original);
}

#[test]
fn should_verify_both_receipts_of_one_file_in_order() {
    let dir = consistent_batch();
    let r = dir.path().join("r");
    std::fs::copy(r.join("doc1.pdf.atl"), r.join("doc1.pdf.original.atl")).unwrap();

    let (_, json) = run_json(&dir.path().join("s"), &r);

    assert_eq!(json["summary"]["total"], 4, "{json}");
    assert_eq!(json["summary"]["unmatched"], 0);
    let receipts: Vec<(&str, &str)> = json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["file"] == "doc1.pdf")
        .map(|i| (i["file"].as_str().unwrap(), i["receipt"].as_str().unwrap()))
        .collect();
    assert_eq!(
        receipts,
        [
            ("doc1.pdf", "doc1.pdf.atl"),
            ("doc1.pdf", "doc1.pdf.original.atl")
        ]
    );
}

#[test]
fn should_refute_batch_when_original_receipt_tampered() {
    let dir = consistent_batch();
    let r = dir.path().join("r");
    let text = std::fs::read_to_string(r.join("doc1.pdf.atl")).unwrap();
    let hash = text.split("\"payload_hash\": \"sha256:").nth(1).unwrap()[..64].to_string();
    let tampered = text.replace(&hash, &"0".repeat(64));
    assert_ne!(text, tampered);
    std::fs::write(r.join("doc1.pdf.original.atl"), tampered).unwrap();

    let (code, json) = run_json(&dir.path().join("s"), &r);

    assert_eq!(code, 1, "{json}");
    assert_eq!(json["status"], "invalid");
    let bad: Vec<&serde_json::Value> = json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["status"] == "invalid")
        .collect();
    assert_eq!(bad.len(), 1);
    assert_eq!(bad[0]["receipt"], "doc1.pdf.original.atl");
}

#[test]
fn should_name_receipt_in_error_row() {
    let dir = consistent_batch();
    let r = dir.path().join("r");
    std::fs::write(r.join("doc1.pdf.original.atl"), "not a receipt").unwrap();
    let s = dir.path().join("s");

    let (code, json) = run_json(&s, &r);
    assert_eq!(code, 2, "{json}");
    let error_row = json["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["status"] == "error")
        .unwrap();
    assert_eq!(error_row["receipt"], "doc1.pdf.original.atl");

    let (_, stdout, _) = run(&s, &r, false);
    assert!(
        stdout.contains("    Receipt: doc1.pdf.original.atl\n    Status: ERROR"),
        "{stdout}"
    );
    assert!(stdout.contains("    Receipt: doc2.pdf.atl\n"), "{stdout}");
}

#[cfg(unix)]
#[test]
fn should_escape_control_characters_in_receipt_name() {
    let dir = consistent_batch();
    let s = dir.path().join("s");
    let r = dir.path().join("r");
    std::fs::rename(s.join("doc1.pdf"), s.join("a\u{1b}b.pdf")).unwrap();
    std::fs::rename(r.join("doc1.pdf.atl"), r.join("a\u{1b}b.pdf.original.atl")).unwrap();

    let (_, stdout, _) = run(&s, &r, false);

    assert!(
        stdout.contains("    Receipt: a\\u{1b}b.pdf.original.atl\n"),
        "{stdout}"
    );
    assert!(!stdout.contains('\u{1b}'), "raw escape character in report");
}

#[test]
fn should_pair_when_one_directory_given_twice() {
    let dir = TempDir::new().unwrap();
    let d = dir.path();
    std::fs::copy(
        fixture(CONSISTENT).join("files/doc1.pdf"),
        d.join("doc1.pdf"),
    )
    .unwrap();
    std::fs::copy(
        fixture(CONSISTENT).join("receipts/doc1.pdf.atl"),
        d.join("doc1.pdf.original.atl"),
    )
    .unwrap();

    let (_, json) = run_json(d, d);

    assert_eq!(json["summary"]["total"], 1, "{json}");
    assert_eq!(json["summary"]["unmatched"], 0);
    assert_eq!(json["items"][0]["receipt"], "doc1.pdf.original.atl");
}

#[test]
fn should_name_both_receipt_forms_in_hints_and_help() {
    let dir = TempDir::new().unwrap();
    let (s, r) = (dir.path().join("s"), dir.path().join("r"));
    std::fs::create_dir(&s).unwrap();
    std::fs::create_dir(&r).unwrap();
    std::fs::write(s.join("a.pdf"), "a").unwrap();
    std::fs::write(r.join("b.pdf.atl"), "{}").unwrap();

    let (code, stdout, stderr) = run(&s, &r, false);

    assert_eq!(code, 3);
    let convention = "<name> alongside <name>.atl or <name>.original.atl";
    assert!(stdout.contains(convention), "report: {stdout}");
    assert!(stderr.contains(convention), "error: {stderr}");

    let help = Command::cargo_bin("atl-cli")
        .unwrap()
        .args(["verify", "--help"])
        .assert()
        .get_output()
        .stdout
        .clone();
    let help = String::from_utf8_lossy(&help).replace('\n', " ");
    assert!(help.contains("<name>.atl"), "{help}");
    assert!(help.contains("<name>.original.atl"), "{help}");
}
