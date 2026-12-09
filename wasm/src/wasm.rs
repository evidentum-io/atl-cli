//! The JavaScript-facing surface of the module.
//!
//! The module has no imports beyond the glue `wasm-bindgen` needs: it neither reads a clock nor
//! reaches a network. The host passes the current time and performs the HTTP GETs the module
//! queues (see [`crate::machine`]).

use wasm_bindgen::prelude::*;

use crate::machine::{Machine, Start};
use crate::trust::TrustFiles;

/// TSA trust material: the files of `trust/tsa-roots` and `trust/tsa-intermediates`.
#[wasm_bindgen]
#[derive(Default)]
pub struct TrustMaterial {
    files: TrustFiles,
}

#[wasm_bindgen]
impl TrustMaterial {
    /// Empty trust material.
    #[wasm_bindgen(constructor)]
    #[must_use]
    #[allow(
        clippy::too_many_arguments,
        reason = "one argument per input field: the wrapper's single call into the module"
    )]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare that trust anchors are supplied (the directory exists, even if it has no files).
    pub fn begin_roots(&mut self) {
        self.files.begin_roots();
    }

    /// Add one trust-anchor file (PEM bundle or one DER certificate).
    pub fn add_root(&mut self, name: String, bytes: Vec<u8>) {
        self.files.add_root(name, bytes);
    }

    /// Declare that intermediates are supplied.
    pub fn begin_intermediates(&mut self) {
        self.files.begin_intermediates();
    }

    /// Add one intermediate-certificate file.
    pub fn add_intermediate(&mut self, name: String, bytes: Vec<u8>) {
        self.files.add_intermediate(name, bytes);
    }
}

/// One verification of a receipt against the SHA-256 of a file, as
/// `atl-cli verify <file> <receipt> --json`.
///
/// Drive it with `poll()`: while it returns `false`, perform the requests from `take_requests()`,
/// hand each response to `deliver()` and poll again. When it returns `true`, `exit_code`, `json`
/// and `error` hold the result. A run that cannot finish ends with exit code 2 and a reason,
/// never with a verdict.
#[wasm_bindgen]
pub struct Verification {
    machine: Machine,
}

#[wasm_bindgen]
impl Verification {
    /// Start a verification.
    ///
    /// - `receipt`: the bytes of the `.atl` file.
    /// - `file_sha256`: the 32-byte SHA-256 of the file the receipt belongs to.
    /// - `source_name`, `receipt_name`: shown as `source_file` and `receipt_file`.
    /// - `log_key`: the `--log-key` value (`base64:` and the key), if the signature is to be
    ///   checked.
    /// - `trust`: the TSA trust material (consumed), if any.
    /// - `online`: allow the block-explorer pass for Bitcoin anchors; `now_ms` is the current time
    ///   in milliseconds since the epoch, used only then.
    #[wasm_bindgen(constructor)]
    #[must_use]
    #[allow(
        clippy::too_many_arguments,
        reason = "one argument per input field: the wrapper's single call into the module"
    )]
    pub fn new(
        receipt: Vec<u8>,
        file_sha256: Vec<u8>,
        source_name: String,
        receipt_name: String,
        log_key: Option<String>,
        trust: Option<TrustMaterial>,
        online: bool,
        now_ms: f64,
    ) -> Self {
        let machine = Machine::new(Start {
            receipt,
            file_sha256,
            source_name,
            receipt_name,
            log_key,
            trust: trust.map(|material| material.files),
            online_now_secs: online.then(|| seconds_since_epoch(now_ms)),
        });
        Self { machine }
    }

    /// Advance as far as possible without responses; `true` when finished.
    pub fn poll(&mut self) -> bool {
        self.machine.poll()
    }

    /// The HTTP GETs queued since the last call, as JSON: `[{"id":0,"url":"...","timeout_ms":10000}]`.
    pub fn take_requests(&mut self) -> String {
        serde_json::to_string(&self.machine.take_requests()).unwrap_or_else(|_| "[]".to_string())
    }

    /// Hand over the response of request `id`: its body when `ok`, otherwise the failure text.
    pub fn deliver(&mut self, id: u32, ok: bool, body: String) {
        self.machine.deliver(id, if ok { Ok(body) } else { Err(body) });
    }

    /// 0 valid, 1 invalid, 2 error, 3 untrusted; 2 until the run has finished.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        self.machine.outcome().map_or(2, |outcome| outcome.exit_code)
    }

    /// The JSON document `atl-cli verify --json` prints; empty when the run ended in an error.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn json(&self) -> String {
        self.machine.outcome().map(|outcome| outcome.json.clone()).unwrap_or_default()
    }

    /// The reason the run ended in an error; empty otherwise.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn error(&self) -> String {
        self.machine.outcome().map_or_else(
            || "the verification has not finished".to_string(),
            |outcome| outcome.error.clone(),
        )
    }
}

/// Whole seconds of a millisecond timestamp. A value that is not a finite non-negative number is
/// 0, which puts every block time in the future and so fails the lookups closed.
fn seconds_since_epoch(now_ms: f64) -> u64 {
    if now_ms.is_finite() && now_ms >= 0.0 {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "finite and non-negative was checked, and the floor leaves a whole number"
        )]
        let seconds = (now_ms / 1000.0).floor() as u64;
        seconds
    } else {
        0
    }
}
