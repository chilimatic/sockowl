//! A start check of the network filters of a fleet unit (step S19).
//!
//! `IPAddressDeny=` and `SocketBindDeny=` of systemd need cgroup v2 with
//! BPF. Where the kernel or systemd cannot attach them, systemd only logs
//! a warning and the unit runs without them. The relay and the hub
//! therefore try once, at start under systemd, what the filters must
//! refuse, and log a warning when it is not refused.

use std::io;
use std::net::{Ipv4Addr, TcpListener, UdpSocket};

/// A port that nothing in the unit uses, for the bind and send tries.
const PROBE_PORT: u16 = 47_466;

/// What a try showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    /// Refused with `EPERM`: the filter is in effect.
    InEffect,
    /// It went through (or the peer refused it): the filter is not in
    /// effect.
    Missing,
    /// Another error: no answer either way.
    Unknown,
}

/// The result of a send (with `IPAddressDeny=any`) or a bind (with
/// `SocketBindDeny=any`) try.
pub fn classify<T>(r: &io::Result<T>) -> Filter {
    match r {
        Ok(_) => Filter::Missing,
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => Filter::InEffect,
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Filter::Missing,
        Err(_) => Filter::Unknown,
    }
}

/// True when systemd started this process (it sets `INVOCATION_ID`): only
/// then are the filters expected.
pub fn under_systemd() -> bool {
    std::env::var_os("INVOCATION_ID").is_some()
}

/// Sends one UDP datagram to 127.0.0.1, which the egress filter of
/// `IPAddressDeny=any` refuses at once with `EPERM` (a TCP connect would
/// only time out: the filter drops the SYN). It goes through when a hub
/// address is 127.0.0.1; [`warning`] says so.
pub fn check_address_deny() -> Filter {
    send_filter(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), |s| {
        s.send_to(b"sockowl sandbox check", (Ipv4Addr::LOCALHOST, PROBE_PORT))
    })
}

/// Only the send decides: a socket that could not be bound (for example
/// `SocketBindDeny=any` refuses the bind to port 0) says nothing about
/// `IPAddressDeny=`.
fn send_filter<S>(bound: io::Result<S>, send: impl FnOnce(&S) -> io::Result<usize>) -> Filter {
    match bound {
        Ok(s) => classify(&send(&s)),
        Err(_) => Filter::Unknown,
    }
}

/// Tries a TCP bind on 127.0.0.1, which `SocketBindDeny=any` refuses
/// (the hub allows only its fleet port).
pub fn check_bind_deny() -> Filter {
    classify(&TcpListener::bind((Ipv4Addr::LOCALHOST, PROBE_PORT)))
}

/// The warning for a filter that is not in effect, if any.
pub fn warning(setting: &str, f: Filter) -> Option<String> {
    match f {
        Filter::InEffect => None,
        Filter::Missing => Some(format!(
            "warning: {setting} of this unit is not in effect (it needs cgroup v2 with BPF): the network sandbox is weaker than designed{}",
            if setting.starts_with("IPAddressDeny") {
                " (unless a hub address is 127.0.0.1, which the filter then allows)"
            } else {
                ""
            }
        )),
        Filter::Unknown => Some(format!(
            "warning: could not check that {setting} of this unit is in effect"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_eperm_shows_the_filter() {
        let e = |code| io::Result::<()>::Err(io::Error::from_raw_os_error(code));
        assert_eq!(classify(&e(libc::EPERM)), Filter::InEffect);
        assert_eq!(classify(&e(libc::ECONNREFUSED)), Filter::Missing);
        assert_eq!(classify(&Ok(())), Filter::Missing);
        assert_eq!(classify(&e(libc::EADDRINUSE)), Filter::Unknown);
        assert_eq!(classify(&e(libc::ETIMEDOUT)), Filter::Unknown);
        assert!(warning("IPAddressDeny=", Filter::InEffect).is_none());
        assert!(
            warning("IPAddressDeny=", Filter::Missing)
                .unwrap()
                .contains("not in effect")
        );
        assert!(
            warning("IPAddressDeny=", Filter::Missing)
                .unwrap()
                .contains("127.0.0.1")
        );
        // Without the filters (as in this test): a bind and a send go
        // through.
        assert_ne!(check_bind_deny(), Filter::InEffect);
        assert_eq!(check_address_deny(), Filter::Missing);
    }

    #[test]
    fn a_refused_bind_says_nothing_about_the_address_filter() {
        let eperm = || io::Error::from_raw_os_error(libc::EPERM);
        let unused = |_: &()| -> io::Result<usize> { panic!("no send without a socket") };
        assert_eq!(send_filter(Err::<(), _>(eperm()), unused), Filter::Unknown);
        assert_eq!(send_filter(Ok(()), |_| Err(eperm())), Filter::InEffect);
        assert_eq!(send_filter(Ok(()), |_| Ok(21)), Filter::Missing);
    }
}
