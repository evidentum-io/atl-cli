//! Helpers shared by the integration tests: the sample corpus.
#![allow(dead_code, reason = "each test crate uses a different part of these helpers")]

use std::path::{Path, PathBuf};

use atl_verify_wasm::TrustFiles;
use sha2::{Digest as _, Sha256};

pub fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus")
}

pub struct Sample {
    pub receipt: Vec<u8>,
    pub source: Vec<u8>,
}

pub fn sample(id: &str) -> Sample {
    let dir = corpus().join(id);
    Sample {
        receipt: std::fs::read(dir.join("receipt.atl")).expect("receipt"),
        source: std::fs::read(dir.join("source.bin")).expect("source"),
    }
}

pub fn sha256(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

/// The roots and intermediates of the sample trust bundle.
pub fn trust() -> TrustFiles {
    let mut files = TrustFiles::new();
    files.begin_roots();
    files.begin_intermediates();
    for (sub, is_root) in [("roots", true), ("intermediates", false)] {
        let mut names: Vec<_> = std::fs::read_dir(corpus().join("trust").join(sub))
            .expect("trust dir")
            .map(|entry| entry.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names {
            let bytes = std::fs::read(corpus().join("trust").join(sub).join(&name)).expect("cert");
            if is_root {
                files.add_root(name, bytes);
            } else {
                files.add_intermediate(name, bytes);
            }
        }
    }
    files
}
