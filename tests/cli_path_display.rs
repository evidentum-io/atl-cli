//! Whole-path text in JSON and in the human report is injective for all paths.

use std::path::PathBuf;

use assert_cmd::Command;
use tempfile::TempDir;

fn test_data(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("test_data")
        .join(rel)
}

fn run(args: &[&std::ffi::OsStr]) -> (String, String) {
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .args(args)
        .output()
        .unwrap();
    (
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn stage_in(dir: &std::path::Path) -> (PathBuf, PathBuf) {
    std::fs::create_dir_all(dir).unwrap();
    let file = dir.join("document.pdf");
    let receipt = dir.join("document.pdf.atl");
    std::fs::copy(test_data("files/document.pdf"), &file).unwrap();
    std::fs::copy(test_data("receipts/valid/document.pdf.atl"), &receipt).unwrap();
    (file, receipt)
}

fn json_single(file: &std::path::Path, receipt: &std::path::Path) -> serde_json::Value {
    let (stdout, _) = run(&[
        "verify".as_ref(),
        file.as_os_str(),
        receipt.as_os_str(),
        "--json".as_ref(),
    ]);
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"))
}

#[test]
fn should_keep_plain_utf8_paths_unchanged_in_json() {
    let tmp = TempDir::new().unwrap();
    let (file, receipt) = stage_in(&tmp.path().join("каталог"));
    let v = json_single(&file, &receipt);
    assert_eq!(v["source_file"], file.to_str().unwrap());
    assert_eq!(v["receipt_file"], receipt.to_str().unwrap());
}

#[test]
fn should_keep_literal_byte_form_path_unchanged_in_json() {
    let tmp = TempDir::new().unwrap();
    let (_file, _receipt) = stage_in(&tmp.path().join("<bytes"));
    // A relative path that literally starts with `<bytes/` is a valid UTF-8
    // path and is shown exactly as given.
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .current_dir(tmp.path())
        .args([
            "verify",
            "<bytes/document.pdf",
            "<bytes/document.pdf.atl",
            "--json",
        ])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["source_file"], "<bytes/document.pdf");
    assert_eq!(v["receipt_file"], "<bytes/document.pdf.atl");
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    fn bad_dir(root: &std::path::Path, tail: u8) -> PathBuf {
        root.join(OsString::from_vec(vec![b'd', tail]))
    }

    #[test]
    fn should_distinguish_invalid_parent_directories_in_single_json() {
        let tmp = TempDir::new().unwrap();
        let (fa, ra) = stage_in(&bad_dir(tmp.path(), 0xff));
        let (fb, rb) = stage_in(&bad_dir(tmp.path(), 0xfe));
        let a = json_single(&fa, &ra);
        let b = json_single(&fb, &rb);
        let sa = a["source_file"].as_str().unwrap();
        assert_eq!(
            sa,
            format!("\u{0}bytes/{}", hex::encode(fa.as_os_str().as_bytes()))
        );
        assert_ne!(sa, b["source_file"].as_str().unwrap());
        assert_ne!(a["receipt_file"], b["receipt_file"]);
    }

    #[test]
    fn should_distinguish_invalid_paths_in_batch_json_dirs() {
        let tmp = TempDir::new().unwrap();
        let da = bad_dir(tmp.path(), 0xff);
        let db = bad_dir(tmp.path(), 0xfe);
        stage_in(&da);
        stage_in(&db);
        let get = |d: &PathBuf| {
            let (stdout, _) = run(&[
                "verify".as_ref(),
                d.as_os_str(),
                d.as_os_str(),
                "--json".as_ref(),
            ]);
            serde_json::from_str::<serde_json::Value>(&stdout).unwrap()
        };
        let (a, b) = (get(&da), get(&db));
        let want = format!("\u{0}bytes/{}", hex::encode(da.as_os_str().as_bytes()));
        assert_eq!(a["source_dir"], want.as_str());
        assert_eq!(a["receipt_dir"], want.as_str());
        assert_ne!(a["source_dir"], b["source_dir"]);
    }

    #[test]
    fn should_show_invalid_path_in_human_report_as_bytes_form() {
        let tmp = TempDir::new().unwrap();
        let (f, r) = stage_in(&bad_dir(tmp.path(), 0xff));
        let (stdout, _) = run(&[
            "verify".as_ref(),
            f.as_os_str(),
            r.as_os_str(),
            "--no-color".as_ref(),
        ]);
        // The NUL of the byte form is escaped, never printed raw.
        let want = format!(
            "File: \\u{{0}}bytes/{}",
            hex::encode(f.as_os_str().as_bytes())
        );
        assert!(!stdout.contains('\0'), "{stdout}");
        assert!(stdout.contains(&want), "{stdout}");
    }
}
