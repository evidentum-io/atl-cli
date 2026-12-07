//! The verification method an output reports: which receipt version the
//! file declared, which rules this build applied, and under which log key.

use atl_core::RECEIPT_SPEC_VERSION;
use serde::Serialize;

use crate::verify::log_key::{canonical_key_id, LogKey};

/// The only signature algorithm this build applies to checkpoints.
const SIGNATURE_ALGORITHM: &str = "ed25519";

/// How a receipt was verified, as reported in the JSON `method` object and
/// the human-readable method lines.
///
/// `receipt_spec_version` is what the receipt claims (it is not signed);
/// the other fields describe what this build did, whatever the receipt said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificationMethod {
    /// `spec_version` of the receipt, byte for byte.
    receipt_spec_version: String,
    /// Algorithm the checkpoint signature is checked with.
    signature_algorithm: &'static str,
    /// Rule set applied: `atl-` and the spec version this build implements.
    rules: String,
    /// `sha256:<hex>` of the `--log-key` key; `None` without the flag.
    log_key_id: Option<String>,
    /// `atl-cli/<package version>`.
    verifier: String,
}

impl VerificationMethod {
    /// Build the method for a receipt declaring `receipt_spec_version`,
    /// checked with `log_key` if one was given.
    #[must_use]
    pub fn new(receipt_spec_version: &str, log_key: Option<&LogKey>) -> Self {
        Self {
            receipt_spec_version: receipt_spec_version.to_string(),
            signature_algorithm: SIGNATURE_ALGORITHM,
            rules: format!("atl-{RECEIPT_SPEC_VERSION}"),
            log_key_id: log_key.map(canonical_key_id),
            verifier: format!("atl-cli/{}", env!("CARGO_PKG_VERSION")),
        }
    }

    /// The human-readable lines printed after the signature line: the
    /// method line, and with a key the key line.
    #[must_use]
    pub fn human_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Verification method: ATL receipt {} (declared), Ed25519 per ATL {}, atl-cli {}",
            self.receipt_spec_version,
            RECEIPT_SPEC_VERSION,
            env!("CARGO_PKG_VERSION")
        )];
        if let Some(id) = &self.log_key_id {
            lines.push(format!(
                "Log key: {id} (compare with the fingerprint the log operator publishes \
                 outside its API)"
            ));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::log_key::parse_log_key;

    const KEY: &str = "base64:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    fn key() -> LogKey {
        parse_log_key(KEY).expect("test key")
    }

    #[test]
    fn should_report_declared_spec_version_verbatim() {
        let m = VerificationMethod::new("9.9.9-x", None);
        assert_eq!(m.receipt_spec_version, "9.9.9-x");
        assert_eq!(m.rules, "atl-2.0.0");
        assert_eq!(m.signature_algorithm, "ed25519");
        assert_eq!(m.verifier, format!("atl-cli/{}", env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn should_report_null_log_key_id_without_key() {
        assert_eq!(VerificationMethod::new("2.0.0", None).log_key_id, None);
    }

    #[test]
    fn should_report_canonical_key_id_with_key() {
        let k = key();
        let id = VerificationMethod::new("2.0.0", Some(&k))
            .log_key_id
            .expect("id");
        assert_eq!(id, canonical_key_id(&k));
        assert!(id.starts_with("sha256:") && id.len() == 7 + 64);
    }

    #[test]
    fn should_print_key_line_only_with_key() {
        let k = key();
        assert_eq!(
            VerificationMethod::new("2.0.0", None).human_lines().len(),
            1
        );
        let lines = VerificationMethod::new("2.0.0", Some(&k)).human_lines();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with(
            "Verification method: ATL receipt 2.0.0 (declared), Ed25519 per ATL 2.0.0, atl-cli 0."
        ));
        assert!(lines[1].starts_with("Log key: sha256:"));
    }
}
