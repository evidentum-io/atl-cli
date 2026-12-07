//! Machine output carries error text as it is; the terminal carries it escaped.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use assert_cmd::Command;
use serde_json::Value;
use tempfile::TempDir;

fn test_data(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("test_data")
        .join(rel)
}

#[test]
fn should_keep_batch_json_error_unescaped() {
    let dir = TempDir::new().unwrap();
    let name = "a\\b.pdf";
    let source = dir.path().join(name);
    std::fs::copy(test_data("files/document.pdf"), &source).unwrap();
    std::fs::copy(
        test_data("receipts/valid/document.pdf.atl"),
        dir.path().join(format!("{name}.atl")),
    )
    .unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o000)).unwrap();
    let d = dir.path().to_str().unwrap();
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .args(["verify", d, d, "--json"])
        .output()
        .unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o644)).unwrap();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let error = json["items"][0]["error"].as_str().unwrap();
    assert!(
        error.contains("a\\b.pdf'") && !error.contains("a\\\\b.pdf"),
        "error must be unescaped: {error}"
    );
}

#[test]
fn should_escape_control_characters_in_stderr_error() {
    let dir = TempDir::new().unwrap();
    let mut receipt: Value = serde_json::from_slice(
        &std::fs::read(test_data("receipts/valid/document.pdf.atl")).unwrap(),
    )
    .unwrap();
    receipt["spec_version"] = Value::from("9\nError: forged\u{1b}[2J\r\u{85}");
    let path = dir.path().join("r.atl");
    std::fs::write(&path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .arg("verify")
        .arg(test_data("files/document.pdf"))
        .arg(&path)
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("Unsupported receipt version"), "{stderr}");
    assert!(!stderr.contains('\x1b'), "raw ESC:\n{stderr}");
    assert!(!stderr.contains('\r'), "raw CR:\n{stderr}");
    assert!(!stderr.contains('\u{85}'), "raw C1:\n{stderr}");
    assert_eq!(stderr.trim_end().lines().count(), 1, "{stderr}");
}

fn stderr_of(args: &[&str]) -> (i32, String) {
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn assert_no_raw_controls(stderr: &str) {
    assert!(
        !stderr
            .chars()
            .any(|c| c == '\u{1b}' || c == '\r' || c == '\u{85}'),
        "raw control character in {stderr:?}"
    );
    assert!(!stderr.contains("\nforged"), "injected line in {stderr:?}");
}

#[test]
fn should_escape_argument_text_in_argument_errors() {
    let bad = "x\nforged: line\u{1b}[2J\r\u{85}";
    let (code, stderr) = stderr_of(&["verify", "a", "b", "--log-key", bad]);
    assert_eq!(code, 2);
    assert_no_raw_controls(&stderr);
    assert!(stderr.contains("\\u{1b}"), "{stderr:?}");

    let flag = format!("--bad\nforged{}", '\u{1b}');
    let (code, stderr) = stderr_of(&["verify", "a", "b", &flag]);
    assert_eq!(code, 2);
    assert_no_raw_controls(&stderr);

    let (code, stderr) = stderr_of(&["bad\nforged\u{1b}cmd"]);
    assert_eq!(code, 2);
    assert_no_raw_controls(&stderr);
}

#[test]
fn should_keep_help_and_version_on_stdout_with_code_zero() {
    for flag in ["--help", "--version"] {
        let out = Command::cargo_bin("atl-cli")
            .unwrap()
            .arg(flag)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{flag}");
        assert!(!out.stdout.is_empty(), "{flag}");
        assert!(out.stderr.is_empty(), "{flag}");
    }
}
