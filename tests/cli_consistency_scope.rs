//! The human batch report may claim only the comparisons that ran.
//!
//! A log instance represented by a single receipt has no partner for ATL
//! v2.0 §5.4.3, so it is not checked. The report must not count it among
//! the instances that were.

use assert_cmd::Command;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn batch_data(set: &str, name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("test_data/batch")
        .join(set)
        .join(name)
}

/// Copy `name` and its receipt from a `test_data/batch` set into `dir`.
fn add_pair(dir: &Path, set: &str, name: &str) {
    std::fs::copy(
        batch_data(set, &format!("files/{name}")),
        dir.join("s").join(name),
    )
    .unwrap();
    std::fs::copy(
        batch_data(set, &format!("receipts/{name}.atl")),
        dir.join("r").join(format!("{name}.atl")),
    )
    .unwrap();
}

fn report(pairs: &[(&str, &str)]) -> String {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir(dir.path().join("s")).unwrap();
    std::fs::create_dir(dir.path().join("r")).unwrap();
    for (set, name) in pairs {
        add_pair(dir.path(), set, name);
    }
    let output = Command::cargo_bin("atl-cli")
        .unwrap()
        .args(["--no-color", "verify"])
        .arg(dir.path().join("s"))
        .arg(dir.path().join("r"))
        .arg("--offline")
        .assert()
        .get_output()
        .clone();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn should_not_claim_uncompared_log_instance_checked_when_groups_are_two_and_one() {
    let out = report(&[
        ("consistent", "doc1.pdf"),
        ("consistent", "doc2.pdf"),
        ("inconsistent", "file-a.pdf"),
    ]);
    assert!(out.contains("Log Consistency: VERIFIED"), "{out}");
    assert!(!out.contains("each checked on its own"), "{out}");
    assert!(!out.contains("3 receipts across 2 log instances"), "{out}");
    assert!(out.contains("1 of 2 log instances"), "{out}");
    assert!(out.contains("(1 pair compared)"), "{out}");
}

#[test]
fn should_count_participants_and_instances_apart_from_comparisons_in_json() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir(dir.path().join("s")).unwrap();
    std::fs::create_dir(dir.path().join("r")).unwrap();
    for (set, name) in [
        ("consistent", "doc1.pdf"),
        ("consistent", "doc2.pdf"),
        ("inconsistent", "file-a.pdf"),
    ] {
        add_pair(dir.path(), set, name);
    }
    let output = Command::cargo_bin("atl-cli")
        .unwrap()
        .args(["--json", "verify"])
        .arg(dir.path().join("s"))
        .arg(dir.path().join("r"))
        .arg("--offline")
        .assert()
        .get_output()
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let c = &json["consistency"];
    assert_eq!(c["receipt_count"], 3, "{c}");
    assert_eq!(c["log_instances"], 2, "{c}");
    assert_eq!(c["cross_checks"].as_array().unwrap().len(), 1, "{c}");
    assert_eq!(c["cross_checks_passed"], 1, "{c}");
}
