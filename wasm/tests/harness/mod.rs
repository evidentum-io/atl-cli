//! Running the built artifact's checks from `cargo test`: they need `dist`, `atl-cli` and `node`.
//!
//! `prepare` is the one step that hands the tests their inputs. It never trusts what is lying
//! around: the artifact is rebuilt from the current tree into a directory of its own (never into
//! `wasm/dist`, which holds the published bytes), and `atl-cli` is built from this workspace and
//! checked for its version.
#![allow(clippy::expect_used, clippy::panic, reason = "test code")]
#![allow(dead_code, reason = "each test crate uses a different part of these helpers")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

pub fn crate_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// The workspace root, where `atl-cli` is.
pub fn workspace_root() -> PathBuf {
    crate_root().parent().expect("the crate lies in the workspace").to_path_buf()
}

/// Where this workspace builds: `CARGO_TARGET_DIR`, or `target` of the workspace.
pub fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| workspace_root().join("target"), PathBuf::from)
}

fn run(command: &mut Command, dir: &Path, what: &str) {
    // The toolchain of the directory decides (`wasm/rust-toolchain.toml` for the artifact): the
    // one `cargo test` runs under is not passed on.
    let status = command
        .current_dir(dir)
        .env_remove("RUSTUP_TOOLCHAIN")
        .status()
        .unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(status.success(), "{what} failed");
}

pub struct Prepared {
    /// The `atl-cli` built from this workspace.
    pub atl_cli: PathBuf,
    /// The directory the artifact was just built into; every consumer reads from here.
    pub dist: PathBuf,
}

/// Rebuild the artifact from the current tree and build the `atl-cli` the comparison runs against
/// from this workspace. Build output goes to `$CARGO_TARGET_DIR`.
pub fn prepare() -> &'static Prepared {
    static PREPARED: OnceLock<Prepared> = OnceLock::new();
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    PREPARED.get_or_init(|| {
        let target = target_dir();
        let dist = target.join("wasm-test-dist");
        run(
            Command::new("bash").arg(crate_root().join("build.sh")).env("DIST_DIR", &dist),
            &crate_root(),
            "build.sh",
        );

        run(
            Command::new("cargo").args(["build", "--release", "--locked", "-p", "atl-cli"]),
            &workspace_root(),
            "building atl-cli",
        );
        let atl_cli = target.join("release/atl-cli");
        let version = Command::new(&atl_cli).arg("--version").output().expect("atl-cli --version");
        assert_eq!(
            String::from_utf8_lossy(&version.stdout).trim(),
            format!("atl-cli {}", env!("CARGO_PKG_VERSION")),
            "not the atl-cli of this workspace"
        );
        Prepared { atl_cli, dist }
    })
}

/// Run node with `dist` as the artifact directory (`ATL_DIST_DIR`).
pub fn node(args: &[&str], dist: &Path) -> std::process::ExitStatus {
    Command::new("node")
        .args(args)
        .env("ATL_DIST_DIR", dist)
        .current_dir(crate_root())
        .status()
        .expect("run node")
}
