//! The one type of atl-cli's `cli/args.rs` that the JSON renderer reads.

/// Verification mode, identical to `atl-cli`'s `cli::args::VerificationMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationMode {
    /// Offline verification only (no network pass ran).
    Offline,
    /// Online verification (the block-explorer pass ran).
    Online,
}
