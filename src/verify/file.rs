//! File hashing and loading

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use atl_core::Receipt;

use crate::error::{CliError, CliResult};

/// Maximum receipt file size (10 MB)
pub const MAX_RECEIPT_SIZE: u64 = 10 * 1024 * 1024;

/// Buffer size for streaming hash (64 KB)
const HASH_BUFFER_SIZE: usize = 64 * 1024;

/// Hash a file using SHA-256 with streaming
///
/// This function streams the file in chunks to avoid loading large files
/// entirely into memory, so memory use is constant and a regular file of any
/// size is hashed.
///
/// # Arguments
///
/// * `path` - Path to the file to hash
///
/// # Errors
///
/// Returns error if:
/// - File does not exist
/// - File cannot be read
pub fn hash_file(path: &Path) -> CliResult<[u8; 32]> {
    // Only a path determined not to exist is "not found"; any other failure
    // to determine existence is a read error.
    if !path
        .try_exists()
        .map_err(|e| CliError::file_read_error(path, e))?
    {
        return Err(CliError::SourceNotFound(path.to_path_buf()));
    }

    // Stream-hash the file
    let file = File::open(path).map_err(|e| CliError::file_read_error(path, e))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_SIZE];

    loop {
        let bytes_read = reader
            .read(&mut buffer)
            .map_err(|e| CliError::file_read_error(path, e))?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    Ok(hasher.finalize().into())
}

/// Parse the text of a `.atl` receipt.
///
/// The one place a receipt's text becomes a [`Receipt`] or a [`CliError`]:
/// `load_receipt` calls it with the file's contents, and the WebAssembly
/// module calls it with the bytes the page handed over.
///
/// # Errors
///
/// - [`CliError::UnsupportedReceiptVersion`] when `spec_version` is not the
///   revision this build implements
/// - [`CliError::InvalidReceiptFormat`] when a property name is repeated
///   (RFC 8785 §3.1)
/// - [`CliError::ReceiptParseError`] for any other text that is not a receipt
pub fn parse_receipt(contents: &str) -> CliResult<Receipt> {
    // `Receipt::from_json`, never `serde_json::from_str`. RFC 8785 §3.1
    // forbids duplicate property names, and that is a property of a byte
    // stream: once JSON has been parsed the duplicate is gone and no
    // inspection recovers it. `serde_json` keeps the last occurrence, so a
    // receipt stating `root_hash` twice is a document two conformant
    // verifiers can reach opposite verdicts on. `from_json` scans the text
    // and refuses it, and it is also the only parse that records the check
    // was made -- a receipt without that record is one `atl-core` will not
    // confirm (`source_text_not_checked`).
    let receipt = Receipt::from_json(contents).map_err(|e| match e {
        // `from_json` gates the version too, and it reports the version it
        // saw and nothing else. This CLI has always told the caller which
        // revision this build implements, which is the actionable half.
        atl_core::AtlError::UnsupportedReceiptVersion(version) => {
            CliError::UnsupportedReceiptVersion {
                version,
                expected: atl_core::RECEIPT_SPEC_VERSION.to_string(),
            }
        }
        // The RFC 8785 §3.1 refusal, which has no other spelling: this
        // receipt repeats a property name, so two conformant verifiers can
        // read different documents out of one byte sequence and both be
        // right. Not a verdict about the evidence -- the file cannot be read
        // as a receipt at all, which is exit 2, exactly like malformed JSON.
        atl_core::AtlError::JcsInputConstraint { path, reason } => CliError::InvalidReceiptFormat(
            format!("duplicate property name at {path}: {reason} (RFC 8785 §3.1)"),
        ),
        // `InvalidReceipt` already wraps `serde_json`'s message; unwrapping
        // it keeps the parse error the caller sees free of a second prefix.
        atl_core::AtlError::InvalidReceipt(message) => CliError::ReceiptParseError(message),
        other => CliError::ReceiptParseError(other.to_string()),
    })?;

    // The version gate is `Receipt::from_json`'s, mapped above. It is asked
    // of `atl-core` and never decided here: this crate once admitted every
    // `2.x` while the core verifier admitted only `2.0.0`, so a `2.0.1`
    // receipt got through the door and was then reported as a *defective
    // receipt* (`receipt_malformed`, exit 1) rather than as a revision this
    // build does not implement. Two parts of one system disagreeing about
    // what they accept is how "could not check" became "checked and false" —
    // and a second gate here, however faithful today, is that same shape
    // waiting to happen.
    //
    // ATL v2.0 §4.2 defines `spec_version` and stops there: no compatibility
    // rule, no statement that a verifier must accept later revisions of the
    // same major version. With nothing written down to rely on, the accepted
    // set is exactly what this build implements — see
    // `atl_core::is_supported_spec_version`.
    debug_assert!(atl_core::is_supported_spec_version(receipt.spec_version()));

    Ok(receipt)
}

/// Format hash as "sha256:{hex}"
///
/// # Arguments
///
/// * `hash` - 32-byte SHA-256 hash
///
/// # Returns
///
/// String in format "sha256:hexvalue"
#[must_use]
pub fn format_hash(hash: &[u8; 32]) -> String {
    format!("sha256:{}", hex::encode(hash))
}

/// Compare computed hash with expected hash string
///
/// # Arguments
///
/// * `computed` - Computed hash bytes
/// * `expected` - Expected hash string in "sha256:hex" format
///
/// # Returns
///
/// `true` if hashes match, `false` otherwise
#[must_use]
pub fn compare_hash(computed: &[u8; 32], expected: &str) -> bool {
    let computed_str = format_hash(computed);
    computed_str == expected
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    const VALID_RECEIPT: &str = include_str!("../../test_data/receipts/valid/document.pdf.atl");

    #[test]
    fn should_parse_receipt_through_one_function() {
        // The text and the file give the same receipt and the same errors:
        // `load_receipt` adds only the existence, size and read checks.
        let from_text = parse_receipt(VALID_RECEIPT).unwrap();
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(VALID_RECEIPT.as_bytes()).unwrap();
        let from_file = crate::verify::single::load_receipt(file.path()).unwrap();
        assert_eq!(
            from_text.entry().payload_hash,
            from_file.entry().payload_hash
        );
        assert_eq!(from_text.spec_version(), from_file.spec_version());

        let duplicate = VALID_RECEIPT.replacen('{', "{\"spec_version\":\"2.0.0\",", 1);
        let wrong_version =
            VALID_RECEIPT.replace("\"spec_version\": \"2.0.0\"", "\"spec_version\": \"1.0.0\"");
        for text in [
            "",
            "not json",
            "{}",
            duplicate.as_str(),
            wrong_version.as_str(),
        ] {
            let direct = parse_receipt(text).unwrap_err();
            let mut file = NamedTempFile::new().unwrap();
            file.write_all(text.as_bytes()).unwrap();
            let through_file = crate::verify::single::load_receipt(file.path()).unwrap_err();
            assert_eq!(direct.to_string(), through_file.to_string(), "{text:?}");
            assert_eq!(direct.exit_code().code(), 2, "{text:?}");
        }
        assert!(matches!(
            parse_receipt(&wrong_version),
            Err(CliError::UnsupportedReceiptVersion { .. })
        ));
        assert!(matches!(
            parse_receipt(&duplicate),
            Err(CliError::InvalidReceiptFormat(_))
        ));
    }

    #[test]
    fn test_hash_file() {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(b"test content").unwrap();

        let hash = hash_file(file.path()).unwrap();
        // SHA-256 of "test content"
        assert_eq!(
            hex::encode(hash),
            "6ae8a75555209fd6c44157c0aed8016e763ff435a19cf186f76863140143ff72"
        );
    }

    #[test]
    fn test_hash_file_not_found() {
        let result = hash_file(Path::new("/nonexistent/file"));
        assert!(matches!(result, Err(CliError::SourceNotFound(_))));
    }

    #[test]
    fn test_hash_file_path_through_regular_file_is_read_error() {
        let file = NamedTempFile::new().unwrap();
        // `file/child`: existence cannot be determined (ENOTDIR), not absent
        let result = hash_file(&file.path().join("child"));
        assert!(matches!(result, Err(CliError::FileReadError { .. })));
    }

    #[test]
    fn test_format_hash() {
        let hash = [0xab; 32];
        let formatted = format_hash(&hash);
        assert_eq!(
            formatted,
            "sha256:abababababababababababababababababababababababababababababababab"
        );
    }

    #[test]
    fn test_compare_hash_match() {
        let hash = [0xab; 32];
        let expected = format!("sha256:{}", hex::encode(hash));
        assert!(compare_hash(&hash, &expected));
    }

    #[test]
    fn test_compare_hash_mismatch() {
        let hash = [0xab; 32];
        let expected = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        assert!(!compare_hash(&hash, expected));
    }

    #[test]
    fn test_hash_empty_file() {
        let file = NamedTempFile::new().unwrap();
        // Empty file
        let hash = hash_file(file.path()).unwrap();
        // SHA-256 of empty string
        assert_eq!(
            hex::encode(hash),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_hash_file_large() {
        let mut file = NamedTempFile::new().unwrap();
        // Write 1MB of data
        let data = vec![0u8; 1024 * 1024];
        file.write_all(&data).unwrap();

        // Should succeed
        let hash = hash_file(file.path());
        assert!(hash.is_ok());
    }

    #[test]
    fn test_hash_file_above_former_size_bound() {
        let file = NamedTempFile::new().unwrap();
        // Sparse file of 1 GiB + 1 bytes: no real disk space is used
        file.as_file().set_len(1024 * 1024 * 1024 + 1).unwrap();

        let hash = hash_file(file.path());
        assert!(hash.is_ok());
    }

    #[test]
    fn test_constants() {
        // Verify constants are set to expected values
        assert_eq!(MAX_RECEIPT_SIZE, 10 * 1024 * 1024);
        assert_eq!(HASH_BUFFER_SIZE, 64 * 1024);
    }

    #[test]
    fn test_format_hash_all_zeros() {
        let hash = [0u8; 32];
        let formatted = format_hash(&hash);
        assert_eq!(
            formatted,
            "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        );
    }

    #[test]
    fn test_format_hash_all_ff() {
        let hash = [0xff; 32];
        let formatted = format_hash(&hash);
        assert_eq!(
            formatted,
            "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        );
    }

    #[test]
    fn test_compare_hash_case_sensitive() {
        let hash = [0xab; 32];
        // Lowercase
        let expected_lower =
            "sha256:abababababababababababababababababababababababababababababababab";
        assert!(compare_hash(&hash, expected_lower));

        // Uppercase should NOT match (SHA-256 hashes are lowercase in our format)
        let expected_upper =
            "sha256:ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB";
        assert!(!compare_hash(&hash, expected_upper));
    }

    #[test]
    fn test_compare_hash_missing_prefix() {
        let hash = [0xab; 32];
        let expected_no_prefix = "abababababababababababababababababababababababababababababababab";
        assert!(!compare_hash(&hash, expected_no_prefix));
    }

    #[test]
    fn test_compare_hash_wrong_prefix() {
        let hash = [0xab; 32];
        let expected_wrong_prefix =
            "sha512:abababababababababababababababababababababababababababababababab";
        assert!(!compare_hash(&hash, expected_wrong_prefix));
    }
}
