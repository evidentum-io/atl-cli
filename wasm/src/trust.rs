//! The caller's TSA trust material, loaded from the files the package carries.
//!
//! `atl-cli verify --tsa-trust-store <dir> --tsa-intermediates <dir>` reads two directories of
//! certificates. Here the caller hands over the same files by name and content, and the same rules
//! apply: hidden names are skipped, files load in name order, a file is PEM when a `-----` marker
//! occurs in its first 4 KiB and a single DER certificate otherwise, and a role that was given but
//! yields no certificate is an error rather than a store quietly missing an anchor.

use atl_cli_logic::error::CliError;
use atl_core::TrustStore;
use der::Decode as _;
use x509_cert::Certificate;

/// The bytes of one certificate file and its name.
#[derive(Debug, Clone)]
struct NamedFile {
    name: String,
    bytes: Vec<u8>,
}

/// Trust material as the page holds it: the files of `trust/tsa-roots` and
/// `trust/tsa-intermediates`.
///
/// A role that was never begun is absent, exactly like an omitted command-line flag; a role that
/// was begun is present, and an empty one is refused when the store is built.
#[derive(Debug, Clone, Default)]
pub struct TrustFiles {
    roots: Option<Vec<NamedFile>>,
    intermediates: Option<Vec<NamedFile>>,
}

/// The trust material could not be turned into a store.
pub type TrustFilesError = CliError;

impl TrustFiles {
    /// No trust material at all.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare that trust anchors were supplied (`--tsa-trust-store` was given).
    pub fn begin_roots(&mut self) {
        self.roots.get_or_insert_with(Vec::new);
    }

    /// Add one trust-anchor file.
    pub fn add_root(&mut self, name: String, bytes: Vec<u8>) {
        self.roots.get_or_insert_with(Vec::new).push(NamedFile { name, bytes });
    }

    /// Declare that intermediates were supplied (`--tsa-intermediates` was given).
    pub fn begin_intermediates(&mut self) {
        self.intermediates.get_or_insert_with(Vec::new);
    }

    /// Add one intermediate-certificate file.
    pub fn add_intermediate(&mut self, name: String, bytes: Vec<u8>) {
        self.intermediates.get_or_insert_with(Vec::new).push(NamedFile { name, bytes });
    }

    /// Build the store the way `atl-cli` builds it from its two flags; `None` when neither role
    /// was supplied.
    ///
    /// # Errors
    ///
    /// [`CliError::TrustStoreError`] when a supplied role has no certificate files, a file does
    /// not parse, or no certificate is found.
    pub fn build(&self) -> Result<Option<TrustStore>, TrustFilesError> {
        if self.roots.is_none() && self.intermediates.is_none() {
            return Ok(None);
        }
        let mut store = match &self.roots {
            Some(files) => load_certificates(files, "trust store")?
                .into_iter()
                .fold(TrustStore::new(), TrustStore::with_anchor_certificate),
            None => TrustStore::new(),
        };
        if let Some(files) = &self.intermediates {
            store = load_certificates(files, "intermediates")?
                .into_iter()
                .fold(store, TrustStore::with_intermediate_certificate);
        }
        Ok(Some(store))
    }
}

fn load_certificates(files: &[NamedFile], role: &str) -> Result<Vec<Certificate>, CliError> {
    let mut listed: Vec<&NamedFile> =
        files.iter().filter(|file| !file.name.starts_with('.')).collect();
    listed.sort_by(|a, b| a.name.cmp(&b.name));
    if listed.is_empty() {
        return Err(CliError::TrustStoreError(format!(
            "no certificate files found in {role} directory"
        )));
    }

    let mut certs = Vec::new();
    for file in listed {
        certs.extend(load_certs_from_file(file)?);
    }
    if certs.is_empty() {
        return Err(CliError::TrustStoreError(format!("no certificates found under {role} path")));
    }
    Ok(certs)
}

fn load_certs_from_file(file: &NamedFile) -> Result<Vec<Certificate>, CliError> {
    if looks_like_pem(&file.bytes) {
        Certificate::load_pem_chain(&file.bytes).map_err(|e| {
            CliError::TrustStoreError(format!(
                "failed to parse PEM certificate(s) in '{}': {e}",
                file.name
            ))
        })
    } else {
        Certificate::from_der(&file.bytes).map(|cert| vec![cert]).map_err(|e| {
            CliError::TrustStoreError(format!(
                "failed to parse DER certificate in '{}': {e}",
                file.name
            ))
        })
    }
}

/// A file is PEM if a `-----` boundary marker occurs in its first 4 KiB; otherwise it is DER.
fn looks_like_pem(bytes: &[u8]) -> bool {
    const SCAN_LIMIT: usize = 4096;
    bytes.get(..SCAN_LIMIT).unwrap_or(bytes).windows(5).any(|w| w == b"-----")
}
