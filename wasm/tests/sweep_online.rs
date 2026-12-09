//! The online half of the comparison: the module and `atl-cli verify --json` over the cases that
//! need the block explorers, with the explorers' answers to `atl-cli` replayed to the module.
//!
//! It needs the network and runs for about half an hour, so it is ignored by default:
//! `cargo test -p atl-verify-wasm --test sweep_online -- --ignored`.

#![allow(clippy::expect_used, clippy::panic, reason = "test code")]

mod harness;

#[test]
#[ignore = "needs the network and takes about half an hour"]
fn the_module_agrees_with_atl_cli_online() {
    let prepared = harness::prepare();
    let report = harness::target_dir().join("wasm-sweep-online.json");
    let status = harness::node(
        &[
            "tests/sweep/sweep.mjs",
            "--atl-cli",
            prepared.atl_cli.to_str().expect("utf-8 path"),
            "--mode",
            "online",
            "--report",
            report.to_str().expect("utf-8 path"),
        ],
        &prepared.dist,
    );
    assert!(status.success(), "the module and atl-cli disagree online; see {}", report.display());
}
