//! CLI argument parsing using clap

pub mod args;

pub use args::VerificationMode;
pub use args::{Args, Command, InspectArgs, VerifyArgs};

use crate::error::CliError;
use crate::verify::display_name::report_safe;
use clap::Parser;
use std::ffi::OsString;

/// Parse CLI arguments from the command line.
///
/// This is the one boundary where an argument error becomes terminal text.
/// `--help` and `--version` are printed as clap prints them (stdout, exit 0).
/// For any other failure the returned text is clap's message; the caller
/// prints it to stderr and exits with code 2. See [`safe_error_text`].
pub fn parse() -> Result<Args, String> {
    let raw: Vec<OsString> = std::env::args_os().collect();
    Args::try_parse_from(&raw).map_err(|e| {
        if !e.use_stderr() {
            e.exit();
        }
        safe_error_text(&e, &raw)
    })
}

/// The message for a failed parse, with no raw control characters.
///
/// Clap puts argument text into its message in several places and rewrites
/// some of it, so the message is not escaped after the fact. The arguments
/// are escaped by [`report_safe`] first and parsed again: the same failure
/// is reported over text that is already safe, and the CLI's own line
/// breaks are kept. If the escaped arguments somehow parse, the original
/// message is returned with every control character other than a line
/// break escaped.
fn safe_error_text(error: &clap::Error, raw: &[OsString]) -> String {
    let escaped: Vec<String> = raw
        .iter()
        .map(|a| report_safe(&a.to_string_lossy()).into_owned())
        .collect();
    let rendered = match Args::try_parse_from(&escaped) {
        Err(again) => again.render().to_string(),
        Ok(_) => error.render().to_string(),
    };
    escape_controls(&rendered)
}

/// `text` with each control character (and the Unicode line and paragraph
/// separators) written as `\u{HEX}`; a line feed is kept.
fn escape_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let control = c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
        if control && c != '\n' {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse CLI arguments from iterator (for testing)
#[allow(dead_code)]
pub fn parse_from<I, T>(iter: I) -> Result<Args, CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    Args::try_parse_from(iter)
        .map_err(|e| CliError::InvalidReceiptFormat(format!("Failed to parse CLI arguments: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_parse_verify_single_file() {
        let args = parse_from(["atl-cli", "verify", "test.pdf", "test.pdf.atl"]).unwrap();
        if let Command::Verify(verify_args) = args.command {
            assert_eq!(verify_args.source, PathBuf::from("test.pdf"));
            assert_eq!(verify_args.receipt, PathBuf::from("test.pdf.atl"));
            assert!(!verify_args.offline);
            assert!(!verify_args.online);
        } else {
            panic!("Expected Verify command");
        }
    }

    #[test]
    fn test_parse_verify_offline() {
        let args =
            parse_from(["atl-cli", "verify", "test.pdf", "test.pdf.atl", "--offline"]).unwrap();
        if let Command::Verify(verify_args) = args.command {
            assert!(verify_args.offline);
            assert!(!verify_args.online);
        } else {
            panic!("Expected Verify command");
        }
    }

    #[test]
    fn test_parse_verify_online() {
        let args =
            parse_from(["atl-cli", "verify", "test.pdf", "test.pdf.atl", "--online"]).unwrap();
        if let Command::Verify(verify_args) = args.command {
            assert!(!verify_args.offline);
            assert!(verify_args.online);
        } else {
            panic!("Expected Verify command");
        }
    }

    #[test]
    fn test_offline_online_conflict() {
        // clap should reject this combination
        let result = parse_from([
            "atl-cli",
            "verify",
            "test.pdf",
            "test.pdf.atl",
            "--offline",
            "--online",
        ]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_inspect() {
        let args = parse_from(["atl-cli", "inspect", "test.pdf.atl"]).unwrap();
        if let Command::Inspect(inspect_args) = args.command {
            assert_eq!(inspect_args.receipt, PathBuf::from("test.pdf.atl"));
        } else {
            panic!("Expected Inspect command");
        }
    }

    #[test]
    fn test_global_flags() {
        let args = parse_from([
            "atl-cli",
            "--quiet",
            "--json",
            "verify",
            "test.pdf",
            "test.pdf.atl",
        ])
        .unwrap();
        assert!(args.quiet);
        assert!(args.json);
    }

    #[test]
    fn test_verbose_flag() {
        let args =
            parse_from(["atl-cli", "verify", "test.pdf", "test.pdf.atl", "--verbose"]).unwrap();
        if let Command::Verify(verify_args) = args.command {
            assert!(verify_args.verbose);
        } else {
            panic!("Expected Verify command");
        }
    }
}
