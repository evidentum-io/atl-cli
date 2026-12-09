//! The module and `atl-cli verify --json` over the whole sample set, offline.
//!
//! One test, one preparation, every case under every key, raw bytes compared. It needs `node`
//! and builds `atl-cli` from this workspace. The online half is `sweep_online.rs`.

#![allow(clippy::expect_used, clippy::panic, reason = "test code")]

mod harness;

#[test]
fn the_module_agrees_with_atl_cli_offline() {
    let prepared = harness::prepare();
    let report = harness::target_dir().join("wasm-sweep-offline.json");
    let status = harness::node(
        &[
            "tests/sweep/sweep.mjs",
            "--atl-cli",
            prepared.atl_cli.to_str().expect("utf-8 path"),
            "--mode",
            "offline",
            "--report",
            report.to_str().expect("utf-8 path"),
        ],
        &prepared.dist,
    );
    assert!(status.success(), "the module and atl-cli disagree offline; see {}", report.display());
}
