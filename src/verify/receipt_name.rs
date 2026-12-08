//! The one rule that maps a receipt's file name to its source file's name.
//!
//! Batch mode pairs `X` with `X.atl` (the current receipt) or with
//! `X.original.atl` (the receipt issued when the file was first accepted).
//! Nothing else in the crate derives a source name from a receipt name.

use std::ffi::{OsStr, OsString};
use std::path::Path;

/// The naming convention batch mode pairs files by, as worded in every hint
/// that tells a caller their files did not pair up.
pub const PAIRING_CONVENTION: &str = "<name> alongside <name>.atl or <name>.original.atl";

/// Which of the two accepted receipt names a receipt carries.
///
/// A source file's receipts are reported in this order:
/// the plain receipt first, then the original one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReceiptKind {
    /// `<source>.atl`
    Plain,
    /// `<source>.original.atl`
    Original,
}

/// Whether `path` carries the `.atl` receipt extension (exactly, lowercase).
#[must_use]
pub fn has_atl_extension(path: &Path) -> bool {
    path.extension() == Some(OsStr::new("atl"))
}

/// The source file a receipt named `receipt_name` accompanies, and by which
/// of the two names.
///
/// `is_source` says whether a name belongs to the set of source files. For a
/// receipt `N.atl`: if `N` is a source, the receipt is `N`'s plain receipt;
/// otherwise, if `N` is `M.original` with a non-empty `M` that is a source,
/// it is `M`'s original receipt; otherwise there is no source. At most one
/// `.original` is removed, and the plain reading wins, so a source literally
/// named `A.original` keeps its own `A.original.atl`.
///
/// Works on `OsStr` throughout so non-UTF-8 names survive intact.
#[must_use]
pub fn source_name_for_receipt(
    receipt_name: &OsStr,
    is_source: impl Fn(&OsStr) -> bool,
) -> Option<(OsString, ReceiptKind)> {
    let receipt = Path::new(receipt_name);
    if !has_atl_extension(receipt) {
        return None;
    }
    let stem = receipt.file_stem()?;
    if is_source(stem) {
        return Some((stem.to_os_string(), ReceiptKind::Plain));
    }
    let original = Path::new(stem);
    if original.extension() != Some(OsStr::new("original")) {
        return None;
    }
    let base = original.file_stem()?;
    if base.is_empty() || !is_source(base) {
        return None;
    }
    Some((base.to_os_string(), ReceiptKind::Original))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(name: &str, sources: &[&str]) -> Option<(String, ReceiptKind)> {
        source_name_for_receipt(OsStr::new(name), |n| {
            sources.iter().any(|s| OsStr::new(s) == n)
        })
        .map(|(s, k)| (s.to_string_lossy().into_owned(), k))
    }

    #[test]
    fn should_pair_plain_receipt_with_source() {
        assert_eq!(
            pair("doc.pdf.atl", &["doc.pdf"]),
            Some(("doc.pdf".to_string(), ReceiptKind::Plain))
        );
    }

    #[test]
    fn should_pair_original_receipt_with_source() {
        assert_eq!(
            pair("X.original.atl", &["X"]),
            Some(("X".to_string(), ReceiptKind::Original))
        );
    }

    #[test]
    fn should_prefer_plain_pair_when_source_has_original_suffix() {
        assert_eq!(
            pair("X.original.atl", &["X", "X.original"]),
            Some(("X.original".to_string(), ReceiptKind::Plain))
        );
    }

    #[test]
    fn should_strip_only_one_original_suffix() {
        assert_eq!(pair("X.original.original.atl", &["X"]), None);
        assert_eq!(
            pair("X.original.original.atl", &["X.original"]),
            Some(("X.original".to_string(), ReceiptKind::Original))
        );
    }

    #[test]
    fn should_not_pair_empty_stem() {
        assert_eq!(pair(".original.atl", &[""]), None);
        assert_eq!(
            pair(".original.atl", &[".original"]),
            Some((".original".to_string(), ReceiptKind::Plain))
        );
        assert_eq!(pair(".original.atl", &["X"]), None);
    }

    #[test]
    fn should_not_pair_other_spellings() {
        for name in [
            "X.ORIGINAL.atl",
            "X.Original.atl",
            "X .original.atl",
            "X.original .atl",
            "X.orig.atl",
            "X_original.atl",
            "X-original.atl",
            "X.\u{43e}riginal.atl",
        ] {
            assert_eq!(pair(name, &["X"]), None, "{name}");
        }
    }

    #[test]
    fn should_not_pair_names_without_exact_atl_extension() {
        assert_eq!(pair("X.original.ATL", &["X"]), None);
        assert_eq!(pair("X.original", &["X"]), None);
        assert_eq!(pair("X", &["X"]), None);
    }

    #[test]
    fn should_not_pair_when_no_source_exists() {
        assert_eq!(pair("X.atl", &["Y"]), None);
        assert_eq!(pair("X.original.atl", &["Y"]), None);
    }

    /// The receipt-to-source mapping at the boundaries where a lossy string
    /// strip and the `Path::extension` / `file_stem` pair can disagree.
    #[test]
    fn strip_atl_suffix_boundaries() {
        let strip = |name: &str, source: &str| pair(name, &[source]).map(|(s, _)| s);

        assert_eq!(strip("doc.pdf.atl", "doc.pdf").as_deref(), Some("doc.pdf"));
        // A receipt for a receipt: the source name keeps its own `.atl`.
        assert_eq!(strip("a.atl.atl", "a.atl").as_deref(), Some("a.atl"));
        // Dotfiles: the leading dot belongs to the stem, not the extension.
        assert_eq!(strip(".hidden.atl", ".hidden").as_deref(), Some(".hidden"));
        assert_eq!(strip(".atl.atl", ".atl").as_deref(), Some(".atl"));
        // A bare `.atl` has no extension at all by Rust's rule, so it names
        // no source, and the receipt walk does not keep it either.
        assert_eq!(strip(".atl", ""), None);
        assert!(!has_atl_extension(Path::new(".atl")));
        // Not receipts.
        assert_eq!(strip("doc.pdf", "doc"), None);
        assert_eq!(strip("noextension", "noextension"), None);
        assert_eq!(strip("doc.ATL", "doc"), None);
    }

    #[cfg(unix)]
    #[test]
    fn should_pair_non_utf8_name() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let source = OsString::from_vec(vec![b'f', 0xff, b'.', b'p']);
        let mut receipt = source.clone().into_vec();
        receipt.extend_from_slice(b".original.atl");
        let lossy_twin = OsString::from_vec(vec![b'f', 0xfe, b'.', b'p']);

        let found = source_name_for_receipt(OsStr::from_bytes(&receipt), |n| n == source);
        assert_eq!(found, Some((source.clone(), ReceiptKind::Original)));
        // Two names that differ only in an invalid byte are different names.
        assert_eq!(
            source_name_for_receipt(OsStr::from_bytes(&receipt), |n| n == lossy_twin),
            None
        );
    }
}
