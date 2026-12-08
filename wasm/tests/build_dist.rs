//! `build.sh` writes the artifact where it is told to and touches nothing else there, and it
//! refuses to build with a tool that is not the pinned one.

#![allow(clippy::expect_used, clippy::panic, reason = "test code")]

mod harness;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;

use sha2::{Digest as _, Sha256};

/// `build.sh` allows one build at a time; the tests of this file take turns.
static ONE_BUILD: Mutex<()> = Mutex::new(());

fn fresh_dir(name: &str) -> PathBuf {
    let dir = harness::target_dir().join(name);
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

fn build(dist: &Path, configure: impl FnOnce(&mut Command)) -> Output {
    let mut command = Command::new("bash");
    command
        .arg(harness::crate_root().join("build.sh"))
        .env("DIST_DIR", dist)
        .env_remove("RUSTUP_TOOLCHAIN")
        .current_dir(harness::crate_root());
    configure(&mut command);
    command.output().expect("run build.sh")
}

fn sha256_hex(path: &Path) -> String {
    hex::encode(Sha256::digest(std::fs::read(path).expect("file")))
}

#[test]
fn should_replace_only_its_three_files_in_the_output_directory() {
    let _turn = ONE_BUILD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let dist = fresh_dir("wasm-ownership-test");
    std::fs::create_dir_all(dist.join("nested")).expect("dir");
    std::fs::write(dist.join("verify.html"), "page").expect("page");
    std::fs::write(dist.join("nested/keep.txt"), "kept").expect("nested");
    std::fs::write(dist.join("atl_verify.wasm"), "stale").expect("stale artifact");

    let output = build(&dist, |_| {});
    assert!(
        output.status.success(),
        "build.sh failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert_eq!(std::fs::read_to_string(dist.join("verify.html")).expect("page"), "page");
    assert_eq!(std::fs::read_to_string(dist.join("nested/keep.txt")).expect("nested"), "kept");
    let wasm = std::fs::read(dist.join("atl_verify.wasm")).expect("wasm");
    assert!(wasm.starts_with(b"\0asm"), "the stale file was not replaced");
    let mut names: Vec<_> = std::fs::read_dir(&dist)
        .expect("dir")
        .map(|entry| entry.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["SHA256SUMS", "atl_verify.mjs", "atl_verify.wasm", "nested", "verify.html"]);

    // Two lines, in this order, each the digest of the file it names.
    let sums = std::fs::read_to_string(dist.join("SHA256SUMS")).expect("sums");
    assert_eq!(
        sums,
        format!(
            "{}  atl_verify.wasm\n{}  atl_verify.mjs\n",
            sha256_hex(&dist.join("atl_verify.wasm")),
            sha256_hex(&dist.join("atl_verify.mjs"))
        )
    );
    std::fs::remove_dir_all(&dist).ok();
}

#[test]
fn should_refuse_to_build_with_another_toolchain_and_write_nothing() {
    let _turn = ONE_BUILD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let dist = fresh_dir("wasm-toolchain-test");
    std::fs::write(dist.join("atl_verify.wasm"), "old").expect("old");
    // An environment override outranks `rust-toolchain.toml`; the build must notice.
    let output = build(&dist, |command| {
        command.env("RUSTUP_TOOLCHAIN", "stable");
    });
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("rustc is not"));
    assert_eq!(std::fs::read_to_string(dist.join("atl_verify.wasm")).expect("old"), "old");
    assert!(!dist.join("atl_verify.mjs").exists() && !dist.join("SHA256SUMS").exists());
    std::fs::remove_dir_all(&dist).ok();
}

#[test]
fn should_refuse_to_build_with_another_wasm_bindgen_and_write_nothing() {
    let _turn = ONE_BUILD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let dist = fresh_dir("wasm-bindgen-test");
    std::fs::write(dist.join("atl_verify.wasm"), "old").expect("old");
    // A tools directory that says both tools are installed, with a wasm-bindgen of another version.
    let tools = fresh_dir("wasm-bindgen-test-tools");
    std::fs::create_dir_all(tools.join("bin")).expect("bin");
    let registry = "(registry+https://github.com/rust-lang/crates.io-index)";
    std::fs::write(
        tools.join(".crates.toml"),
        format!(
            "[v1]\n\"wasm-bindgen-cli 0.2.130 {registry}\" = [\"wasm-bindgen\"]\n\
             \"wasm-opt 0.133.0 {registry}\" = [\"wasm-opt\"]\n"
        ),
    )
    .expect("crates");
    let fake = tools.join("bin/wasm-bindgen");
    std::fs::write(&fake, "#!/bin/sh\necho 'wasm-bindgen 0.2.1'\n").expect("fake");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("mode");
    }

    let output = build(&dist, |command| {
        command.env("ATL_WASM_TOOLS_DIR", &tools);
    });
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("wasm-bindgen is not"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read_to_string(dist.join("atl_verify.wasm")).expect("old"), "old");
    assert!(!dist.join("atl_verify.mjs").exists() && !dist.join("SHA256SUMS").exists());
    std::fs::remove_dir_all(&dist).ok();
    std::fs::remove_dir_all(&tools).ok();
}

#[test]
fn should_refuse_to_build_with_another_wasm_opt_and_write_nothing() {
    let _turn = ONE_BUILD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let dist = fresh_dir("wasm-opt-test");
    std::fs::write(dist.join("atl_verify.wasm"), "old").expect("old");
    // Both tools are registered as installed; the wasm-opt that would run is of another version.
    let tools = fresh_dir("wasm-opt-test-tools");
    std::fs::create_dir_all(tools.join("bin")).expect("bin");
    let registry = "(registry+https://github.com/rust-lang/crates.io-index)";
    std::fs::write(
        tools.join(".crates.toml"),
        format!(
            "[v1]\n\"wasm-bindgen-cli 0.2.130 {registry}\" = [\"wasm-bindgen\"]\n\
             \"wasm-opt 0.133.0 {registry}\" = [\"wasm-opt\"]\n"
        ),
    )
    .expect("crates");
    for (name, says) in
        [("wasm-bindgen", "wasm-bindgen 0.2.130"), ("wasm-opt", "wasm-opt version 99 (version_99)")]
    {
        let fake = tools.join("bin").join(name);
        std::fs::write(&fake, format!("#!/bin/sh\necho '{says}'\n")).expect("fake");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("mode");
        }
    }
    let output = build(&dist, |command| {
        command.env("ATL_WASM_TOOLS_DIR", &tools);
    });
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("wasm-opt is not"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read_to_string(dist.join("atl_verify.wasm")).expect("old"), "old");
    assert!(!dist.join("atl_verify.mjs").exists() && !dist.join("SHA256SUMS").exists());
    std::fs::remove_dir_all(&dist).ok();
    std::fs::remove_dir_all(&tools).ok();
}

#[test]
fn should_refuse_to_assemble_glue_of_another_shape_and_write_nothing() {
    let work = fresh_dir("wasm-assemble-test");
    std::fs::write(work.join("glue.js"), "export function unexpected() {}\n").expect("glue");
    let out = work.join("atl_verify.mjs");
    let status = Command::new("node")
        .args(["js/assemble.mjs"])
        .arg(work.join("glue.js"))
        .arg(harness::crate_root().join("js/wrapper.js"))
        .arg(&out)
        .current_dir(harness::crate_root())
        .output()
        .expect("run node");
    assert!(!status.status.success());
    assert!(String::from_utf8_lossy(&status.stderr).contains("not shaped as expected"));
    assert!(!out.exists());
    std::fs::remove_dir_all(&work).ok();
}
