//! File names with control characters cannot forge lines in the human report.

use std::path::PathBuf;

use assert_cmd::Command;
use tempfile::TempDir;

fn test_data(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("test_data")
        .join(rel)
}

const NAME: &str = "a\nCheckpoint signature: verified\r\x1b[2J\u{85}.pdf";

fn stage() -> TempDir {
    let dir = TempDir::new().unwrap();
    std::fs::copy(test_data("files/document.pdf"), dir.path().join(NAME)).unwrap();
    std::fs::copy(
        test_data("receipts/valid/document.pdf.atl"),
        dir.path().join(format!("{NAME}.atl")),
    )
    .unwrap();
    dir
}

fn assert_report_is_safe(stdout: &str) {
    let signature_lines = stdout
        .lines()
        .filter(|l| l.starts_with("Checkpoint signature:"))
        .count();
    assert!(signature_lines <= 1, "forged line in report:\n{stdout}");
    assert!(!stdout.contains('\r'), "raw CR in report");
    assert!(!stdout.contains('\x1b'), "raw ESC in report");
    assert!(!stdout.contains('\u{85}'), "raw C1 in report");
    assert!(
        stdout.contains("\\u{a}"),
        "escaped name expected:\n{stdout}"
    );
}

#[test]
fn should_escape_control_characters_in_single_report() {
    let dir = stage();
    let file = dir.path().join(NAME);
    let receipt = dir.path().join(format!("{NAME}.atl"));
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .args(["verify"])
        .arg(&file)
        .arg(&receipt)
        .arg("--no-color")
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_report_is_safe(&stdout);
    assert_eq!(
        stdout
            .lines()
            .filter(|l| l.starts_with("Checkpoint signature:"))
            .count(),
        1,
        "{stdout}"
    );
}

#[test]
fn should_escape_control_characters_in_batch_report() {
    let dir = stage();
    let d = dir.path().to_str().unwrap();
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .args(["verify", d, d, "--no-color"])
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_report_is_safe(&stdout);
}
