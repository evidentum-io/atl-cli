//! Loading of the caller's TSA trust material.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code"
)]

mod common;

use atl_verify_wasm::TrustFiles;
use der::Encode as _;
use x509_cert::Certificate;

fn first_pem() -> Vec<u8> {
    let dir = common::corpus().join("trust/roots");
    let mut names: Vec<_> =
        std::fs::read_dir(dir).expect("dir").map(|e| e.expect("entry").path()).collect();
    names.sort();
    std::fs::read(&names[0]).expect("pem")
}

#[test]
fn nothing_supplied_is_no_store() {
    assert!(TrustFiles::new().build().expect("builds").is_none());
}

#[test]
fn the_sample_bundle_builds_a_store() {
    assert!(common::trust().build().expect("builds").is_some());
}

#[test]
fn a_role_without_files_is_refused_not_ignored() {
    let mut files = TrustFiles::new();
    files.begin_roots();
    let error = files.build().expect_err("empty roots");
    assert!(error.to_string().contains("no certificate files found in trust store"), "{error}");
    assert_eq!(error.exit_code().code(), 2);

    let mut files = TrustFiles::new();
    files.begin_intermediates();
    let error = files.build().expect_err("empty intermediates");
    assert!(error.to_string().contains("intermediates"), "{error}");
}

#[test]
fn hidden_files_are_skipped_like_in_a_directory_listing() {
    let mut files = TrustFiles::new();
    files.add_root(".DS_Store".to_string(), b"not a certificate".to_vec());
    let error = files.build().expect_err("only a hidden file");
    assert!(error.to_string().contains("no certificate files found"), "{error}");

    files.add_root("root.pem".to_string(), first_pem());
    assert!(files.build().expect("hidden file ignored").is_some());
}

#[test]
fn an_unparsable_file_is_refused_by_name() {
    let mut files = TrustFiles::new();
    files.add_root("broken.pem".to_string(), b"-----BEGIN CERTIFICATE-----\nAAAA\n".to_vec());
    let error = files.build().expect_err("broken pem");
    assert!(error.to_string().contains("broken.pem"), "{error}");

    let mut files = TrustFiles::new();
    files.add_root("broken.der".to_string(), b"\x30\x03\x01\x01\x00".to_vec());
    let error = files.build().expect_err("broken der");
    assert!(error.to_string().contains("DER"), "{error}");
}

#[test]
fn a_single_der_certificate_is_accepted() {
    let pem = first_pem();
    let der = Certificate::load_pem_chain(&pem).expect("pem")[0].to_der().expect("der");
    let mut files = TrustFiles::new();
    files.add_root("root.der".to_string(), der);
    assert!(files.build().expect("builds").is_some());
}

#[test]
fn intermediates_alone_give_a_store_without_anchors() {
    let mut files = TrustFiles::new();
    files.add_intermediate("bridge.pem".to_string(), first_pem());
    assert!(files.build().expect("builds").is_some());
}
