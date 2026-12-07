//! The one way a file name becomes text in batch reports.
//!
//! A name that is valid UTF-8 is shown unchanged. Any other name (legal on
//! Linux) is shown as `<bytes/HEX>`, where `HEX` is the lowercase hex of the
//! name's bytes. `/` cannot occur in a file name, so this form cannot be
//! confused with an ordinary name, and distinct names always map to distinct
//! text; a lossy conversion would merge them. Whole paths are different: see
//! [`path_display_name`].

use std::borrow::Cow;
use std::fmt::Write as _;
use std::path::Path;

/// Text that is safe to print on one line of the human-readable report.
///
/// External text (file names, paths, error details) may hold control
/// characters that would start a new line or drive the terminal. Every
/// control character (C0, DEL, C1) and the Unicode line and paragraph
/// separators become `\u{HEX}`, and `\` becomes `\\`, so the result is
/// unambiguous and distinct inputs stay distinct. Text without such
/// characters is returned unchanged. Only the human report applies this;
/// JSON output carries names as they are.
#[must_use]
pub fn report_safe(text: &str) -> Cow<'_, str> {
    let needs_escape =
        |c: char| c == '\\' || c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
    if !text.chars().any(needs_escape) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if needs_escape(c) {
            // Writing to a `String` cannot fail.
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// Marker that opens the byte form of a whole path that is not UTF-8.
///
/// A NUL cannot occur in a Unix path, so no valid UTF-8 path starts with it
/// and the byte form cannot be confused with any path shown unchanged.
#[cfg(unix)]
const PATH_BYTES_MARKER: &str = "\u{0}bytes/";

/// A whole path as text, injective over all paths (Unix).
///
/// A valid UTF-8 path is shown unchanged. A path that is not valid UTF-8 is
/// shown as `NUL` + `bytes/` + the lowercase hex of all its bytes. Distinct
/// paths give distinct text. On non-Unix platforms paths are text and a
/// non-UTF-8 path is shown lossily. This is the single source of path text for
/// JSON and, through [`report_path`], for the human report, which escapes the
/// NUL so it never reaches the terminal.
#[must_use]
pub fn path_display_name(path: &Path) -> String {
    if let Some(text) = path.to_str() {
        return text.to_owned();
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        format!(
            "{PATH_BYTES_MARKER}{}",
            hex::encode(path.as_os_str().as_bytes())
        )
    }
    #[cfg(not(unix))]
    {
        // Non-Unix platforms store paths as text; there is no byte form to show.
        path.to_string_lossy().into_owned()
    }
}

/// A path as one safe line of report text: [`path_display_name`], then escaped.
#[must_use]
pub fn report_path(path: &Path) -> String {
    report_safe(&path_display_name(path)).into_owned()
}

/// Text for the final component of `path`, reversible for every name.
#[must_use]
pub fn file_display_name(path: &Path) -> String {
    let Some(name) = path.file_name() else {
        return String::new();
    };
    if let Some(text) = name.to_str() {
        return text.to_owned();
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        format!("<bytes/{}>", hex::encode(name.as_bytes()))
    }
    #[cfg(not(unix))]
    {
        // Non-Unix platforms store names as text; there is no byte form to show.
        name.to_string_lossy().into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_keep_valid_utf8_name_unchanged() {
        assert_eq!(file_display_name(Path::new("dir/файл.pdf")), "файл.pdf");
    }

    #[test]
    fn should_escape_control_characters_and_backslash() {
        assert_eq!(
            report_safe("a\nb\r\t\x1b\u{85}\x7f\u{2028}"),
            "a\\u{a}b\\u{d}\\u{9}\\u{1b}\\u{85}\\u{7f}\\u{2028}"
        );
        assert_eq!(report_safe("a\\nb"), "a\\\\nb");
        assert_ne!(report_safe("a\nb"), report_safe("a\\nb"));
    }

    #[test]
    fn should_leave_plain_text_borrowed() {
        assert!(matches!(report_safe("файл.pdf"), Cow::Borrowed(_)));
    }

    #[test]
    fn should_return_empty_when_no_file_name() {
        assert_eq!(file_display_name(Path::new("/")), "");
    }

    #[cfg(unix)]
    #[test]
    fn should_distinguish_invalid_utf8_names() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let a = file_display_name(Path::new(OsStr::from_bytes(b"f\xff.bin")));
        let b = file_display_name(Path::new(OsStr::from_bytes(b"f\xfe.bin")));
        assert_eq!(a, "<bytes/66ff2e62696e>");
        assert_ne!(a, b);
    }

    #[test]
    fn should_keep_valid_utf8_path_unchanged() {
        assert_eq!(path_display_name(Path::new("dir/файл.pdf")), "dir/файл.pdf");
    }

    #[test]
    fn should_keep_literal_byte_form_path_unchanged() {
        assert_eq!(path_display_name(Path::new("<bytes/ab>")), "<bytes/ab>");
        assert_eq!(
            path_display_name(Path::new("<bytes/<bytes/ab>")),
            "<bytes/<bytes/ab>"
        );
    }

    #[cfg(unix)]
    #[test]
    fn should_show_invalid_path_as_hex_of_all_bytes() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let a = path_display_name(Path::new(OsStr::from_bytes(b"d\xff/f.bin")));
        let b = path_display_name(Path::new(OsStr::from_bytes(b"d\xfe/f.bin")));
        assert_eq!(a, "\u{0}bytes/64ff2f662e62696e");
        assert_ne!(a, b);
        // No valid UTF-8 path can spell the NUL form.
        assert_ne!(path_display_name(Path::new("bytes/64ff2f662e62696e")), a);
    }
}
