//! Fleet keys of sockowl.
//!
//! - [`sign`]: signed structures bound to a context and the fleet
//!   fingerprint, the key kinds and the contexts each kind may sign, and
//!   the signature of an event envelope.
//! - [`keyfile`]: secret key files, plain (with a mode check) or
//!   encrypted with a passphrase (Argon2id).
//! - [`keys`]: new key pairs, written as new files with the paths of the
//!   design.
//! - [`manifest`]: member entries and the static genesis manifest.
//! - [`chain`]: the manifest chain on top of the genesis: versions that
//!   only grow, signed by the controllers of their parent, and the floor.
//! - [`init`]: `sockowl fleet init`: the members file, the controller
//!   keys, the recovery key and the genesis file.
//! - [`host`]: the fleet state `sockowld` keeps on a host: the pinned
//!   fleet and the manifest head it verified itself.
//! - [`store`]: the encrypted event store on fjall (the hub store and
//!   the host ledger).
//! - [`ledger`]: the host ledger `ledger/<host>` in that store: signed,
//!   hash chained entries, replayed and checked at each open.
//! - [`write`]: signed writes (`sockowl/write/v1`): the map, the checks
//!   of the hub and of the target host, the nonces and the rate limit.
//! - [`statement`]: state statements of hosts (`sockowl/state/v1`) and
//!   head beacons of controllers (`sockowl/beacon/v1`).
//! - [`clock`]: the wall clock, with a test offset under the feature
//!   `test-clock`.
//! - [`show_path`]: how a path is shown in every signing prompt.

#![forbid(unsafe_code)]

pub mod ack;
pub mod chain;
pub mod clock;
pub mod host;
pub mod init;
pub mod keyfile;
pub mod keys;
pub mod ledger;
pub mod manifest;
pub mod sandbox;
pub mod sign;
pub mod statement;
pub mod store;
pub mod write;

pub use keyfile::{KeyFileError, Secret};
pub use sign::{Context, KeyKind, PublicKey, SecretKey, SignError, SignedMap};

/// Shows a path (or any untrusted bytes) in a signing prompt, so that two
/// paths that look the same are never shown the same.
///
/// Printable ASCII stays as it is, except `\`. Every other character
/// (control characters, `\` and everything outside ASCII) is shown as
/// `\u{…}` with its code point in lowercase hex. Each byte that is not
/// part of valid UTF-8 is shown as `\x{…}` with the byte in two lowercase
/// hex digits. So `/usr/bіn/curl` with a Cyrillic `і` shows as
/// `/usr/b\u{456}n/curl`, and the byte 0xff as `\x{ff}`.
pub fn show_path(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if (' '..='~').contains(&c) && c != '\\' {
                out.push(c);
            } else {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
        }
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{{{b:02x}}}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::show_path;

    #[test]
    fn cyrillic_i_is_visible() {
        assert_eq!(
            show_path("/usr/b\u{456}n/curl".as_bytes()),
            "/usr/b\\u{456}n/curl"
        );
        assert_eq!(show_path(b"/usr/bin/curl"), "/usr/bin/curl");
    }

    #[test]
    fn controls_backslash_and_bad_bytes_are_escaped() {
        assert_eq!(show_path(b"a\nb\tc\x7f"), "a\\u{a}b\\u{9}c\\u{7f}");
        assert_eq!(show_path(b"a\\u{456}"), "a\\u{5c}u{456}");
        assert_eq!(show_path(b"\xff/\xc3"), "\\x{ff}/\\x{c3}");
        // Invisible format characters and wide characters.
        assert_eq!(
            show_path("\u{202e}x\u{200b}".as_bytes()),
            "\\u{202e}x\\u{200b}"
        );
        assert_eq!(show_path("\u{1f600}".as_bytes()), "\\u{1f600}");
        assert_eq!(show_path(b""), "");
    }
}
