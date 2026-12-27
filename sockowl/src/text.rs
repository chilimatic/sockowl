//! Cleaning of untrusted strings before they reach the terminal. The
//! functions live in `sockowl_proto::rawstr`, next to `RawStr::shown`.

pub use sockowl_proto::rawstr::{display, is_format, sanitize};
