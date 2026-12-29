//! The minimal fleet hub of phase 1 (`docs/MULTIHOST.md`, "The minimal
//! hub").
//!
//! - [`sessions`]: Noise sessions of relays and UIs on TCP and on a unix
//!   socket: the caps on connections before the handshake, the member
//!   check against the manifest, the hello, host updates and their
//!   problems, and the updates per host to subscribed UIs.
//! - [`store`]: the encrypted hub store (manifest, last TAI64N per
//!   member, confirmed addresses, state statements, beacon counters,
//!   proposals). No host data.
//! - [`metrics`]: the fleet metrics and the admin socket (`sockowl fleet
//!   status`, the reset of one member's stored timestamp).
//!
//! The hub talks to hosts that may be hostile after the handshake: every
//! input is bounded (counts, bytes, rates), no peer input panics, and
//! every queue and thread has a cap.

#![forbid(unsafe_code)]

pub mod metrics;
pub mod sessions;
pub mod store;

#[cfg(test)]
pub(crate) mod testutil {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// A fresh directory with mode 0700 under the temp dir, removed on
    /// drop.
    pub(crate) struct TempDir(pub(crate) PathBuf);

    impl TempDir {
        pub(crate) fn new(name: &str) -> TempDir {
            let rnd = sockowl_fleet::Secret::random().unwrap();
            let p = std::env::temp_dir().join(format!(
                "sockowl-hub-{name}-{}",
                sockowl_proto::cbor::hex(&rnd.expose()[..8])
            ));
            std::fs::create_dir(&p).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
            TempDir(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
