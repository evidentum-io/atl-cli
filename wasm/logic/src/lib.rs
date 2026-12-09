#![doc = include_str!("../README.md")]

// Defined before the included modules so that the `println!` inside `output/json.rs` resolves to
// this one (textual macro scope) and fills the buffer instead of writing to a stdout that does not
// exist in a browser.
macro_rules! println {
    () => {
        $crate::capture::push_line(::core::format_args!(""))
    };
    ($($arg:tt)*) => {
        $crate::capture::push_line(::core::format_args!($($arg)*))
    };
}

pub mod capture;
pub mod cli;
// The included atl-cli files are never reformatted: they are read only.
#[allow(
    missing_docs,
    unused,
    dead_code,
    deprecated,
    unused_qualifications,
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::restriction,
    reason = "atl-cli source, compiled unchanged; held to atl-cli's own gates"
)]
#[rustfmt::skip]
#[path = "../../../src/error.rs"]
pub mod error;
pub mod net;
#[allow(
    missing_docs,
    unused,
    dead_code,
    deprecated,
    unused_qualifications,
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::restriction,
    reason = "atl-cli source, compiled unchanged; held to atl-cli's own gates"
)]
#[rustfmt::skip]
#[path = "../../../src/verify/mod.rs"]
pub mod verify;

pub mod output;
