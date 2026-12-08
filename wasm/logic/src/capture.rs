//! A buffer that stands in for stdout while the included atl-cli renderer runs.

use std::cell::RefCell;
use std::fmt::{Arguments, Write as _};

thread_local! {
    static BUFFER: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Append one line, exactly as `println!` would have written it.
pub fn push_line(args: Arguments<'_>) {
    BUFFER.with(|buffer| {
        let mut buffer = buffer.borrow_mut();
        // Writing into a `String` cannot fail.
        let _ = buffer.write_fmt(args);
        buffer.push('\n');
    });
}

/// Take everything captured so far and leave the buffer empty.
#[must_use]
pub fn take() -> String {
    BUFFER.with(|buffer| std::mem::take(&mut *buffer.borrow_mut()))
}
