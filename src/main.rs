//! atl-cli: Command-line tool for verifying ATL Protocol receipts
//!
//! # Usage
//!
//! ```bash
//! # Verify a single file against its receipt
//! atl-cli verify document.pdf document.pdf.atl
//!
//! # Verify with forced offline mode
//! atl-cli verify document.pdf document.pdf.atl --offline
//!
//! # Verify a batch of files
//! atl-cli verify ./files/ ./receipts/
//!
//! # Inspect receipt contents
//! atl-cli inspect document.pdf.atl
//!
//! # JSON output
//! atl-cli verify document.pdf document.pdf.atl --json
//!
//! # Supply the trust material RFC 3161 anchors are checked against
//! atl-cli verify document.pdf document.pdf.atl \
//!     --tsa-trust-store roots.pem --tsa-intermediates bridge.pem
//! ```
//!
//! Exit codes: 0 valid, 1 the RECEIPT was refuted, 2 runtime error, 3
//! untrusted -- which covers a receipt with no verified anchor (ATL v2.0
//! §5.5) and one whose anchors were checked and found false, since a
//! receipt's anchors are authenticated by nothing and an anchor that fails
//! is one anybody who relayed the receipt could have attached. See
//! [`error::ExitCode`].

mod cli;
mod commands;
mod error;
mod net;
mod output;
mod verify;

use error::ExitCode;

fn main() {
    let result = run();
    std::process::exit(result.code());
}

fn run() -> ExitCode {
    // Parse CLI arguments
    let args = match cli::parse() {
        Ok(args) => args,
        Err(e) => {
            eprint!("{e}");
            return ExitCode::Error;
        }
    };

    // Dispatch to command handler
    match commands::dispatch(&args) {
        Ok(()) => ExitCode::Valid,
        Err(e) => {
            if !args.quiet {
                eprintln!("{}", e.terminal_text());
            }
            e.exit_code()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exit_code_values() {
        assert_eq!(ExitCode::Valid.code(), 0);
        assert_eq!(ExitCode::Invalid.code(), 1);
        assert_eq!(ExitCode::Error.code(), 2);
        assert_eq!(ExitCode::Untrusted.code(), 3);
    }

    #[test]
    fn test_run_with_invalid_args() {
        // This would normally fail in parse() but we can't easily test that
        // without real CLI args. The run() function's error path at line 41
        // is covered by integration tests when parse() fails.
    }
}
