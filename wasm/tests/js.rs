//! The shipped artifact, exercised the way a page uses it (through node).

#![allow(clippy::expect_used, clippy::panic, reason = "test code")]

mod harness;

#[test]
fn the_artifact_behaves() {
    let prepared = harness::prepare();
    assert!(
        harness::node(
            &[
                "--test",
                "tests/js/module.test.mjs",
                "tests/js/exact.test.mjs",
                "tests/js/input.test.mjs",
            ],
            &prepared.dist
        )
        .success()
    );
}
