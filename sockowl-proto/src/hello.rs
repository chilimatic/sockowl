//! The hello of a network session and the version negotiation.
//!
//! Each side of a Noise session sends one [`HelloV1`] as the first
//! envelope of its first update. It names, per message type, the highest
//! version the sender can read and write. Each side then writes
//! `min(own, peer)` of each type ([`negotiate`]).
//!
//! The hello carries the Noise handshake hash of its session, and the
//! receiver compares it with the hash of its own session
//! ([`HelloV1::verify`]). So a hello of another session (for example one
//! with lower versions, to force a downgrade) is refused, also when it
//! comes through the encrypted channel.
//!
//! The hello also carries the sender's manifest head and its wall clock.
//! The hub compares the clock with its own ([`HelloV1::skew_ms`]); a
//! difference over [`MAX_CLOCK_SKEW_MS`] is a yellow problem.

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;

use crate::Hash;
use crate::limits::{MAX_HELLO_TYPES, MAX_TYPE_NAME};
use crate::net::{HostToHubV1, HubToHostV1, HubToUiV1, UiToHubV1};
use crate::version::Versioned;

/// The largest clock difference between a member and the hub that is not
/// a problem.
pub const MAX_CLOCK_SKEW_MS: u64 = 60_000;

/// The name of a message type, for example `sockowl/net/host-to-hub`:
/// 1 to [`MAX_TYPE_NAME`] bytes of `a` to `z`, `0` to `9`, `-` and `/`,
/// with no empty part between the `/`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct TypeName(String);

impl TypeName {
    pub fn new(s: &str) -> Result<TypeName, String> {
        let ok = !s.is_empty()
            && s.len() <= MAX_TYPE_NAME
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'/')
            && s.split('/').all(|part| !part.is_empty());
        if ok {
            Ok(TypeName(s.to_owned()))
        } else {
            Err(format!("bad type name {:?}", s.escape_debug().to_string()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for TypeName {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for TypeName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        TypeName::new(&s).map_err(de::Error::custom)
    }
}

/// The head of the manifest chain a member knows: its `seq` and the hash
/// of that version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestHead {
    pub seq: u64,
    pub hash: Hash,
}

/// The first envelope of each side of a network session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloV1 {
    /// The Noise handshake hash of the session this hello is for.
    pub handshake: Hash,
    /// Per message type, the highest version the sender reads and writes.
    /// At most [`MAX_HELLO_TYPES`] entries (the decoder stops at one
    /// more), each version at least 1.
    #[serde(deserialize_with = "bounded_versions")]
    pub versions: BTreeMap<TypeName, u16>,
    /// The manifest head the sender knows; None before it has a manifest.
    pub head: Option<ManifestHead>,
    /// The sender's wall clock, in milliseconds since the Unix epoch. Used
    /// only for the clock skew check.
    pub clock_ms: u64,
}

/// Reads the versions of a hello and fails at more than
/// [`MAX_HELLO_TYPES`] entries, before it reads the rest.
fn bounded_versions<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<TypeName, u16>, D::Error> {
    struct V;
    impl<'de> de::Visitor<'de> for V {
        type Value = BTreeMap<TypeName, u16>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a map of at most {MAX_HELLO_TYPES} types")
        }
        fn visit_map<A: de::MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some(name) = m.next_key::<TypeName>()? {
                if out.len() >= MAX_HELLO_TYPES {
                    return Err(de::Error::custom("too many types in the hello"));
                }
                let v: u16 = m.next_value()?;
                out.insert(name, v);
            }
            Ok(out)
        }
    }
    d.deserialize_map(V)
}

impl Versioned for HelloV1 {
    const TYPE: &'static str = "sockowl/net/hello";
    const VERSION: u16 = 1;
}
crate::versions!(HelloV1);

/// Why a hello or a negotiation is refused. Each one closes the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloError {
    /// The hello names the handshake hash of another session.
    WrongSession,
    /// More than [`MAX_HELLO_TYPES`] types.
    TooManyTypes,
    /// A type with version 0.
    ZeroVersion,
    /// The peer does not name a type this session needs.
    Missing(&'static str),
    /// The peer's highest version of a type this session needs is lower
    /// than the lowest one this side still reads and writes: "protocol
    /// version too old".
    TooOld { name: &'static str, peer: u16 },
}

impl fmt::Display for HelloError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HelloError::WrongSession => f.write_str("hello of another session"),
            HelloError::TooManyTypes => f.write_str("too many types in the hello"),
            HelloError::ZeroVersion => f.write_str("version 0 in the hello"),
            HelloError::Missing(n) => write!(f, "peer does not know {n}"),
            HelloError::TooOld { name, peer } => {
                write!(f, "peer has version {peer} of {name}, too old")
            }
        }
    }
}

impl std::error::Error for HelloError {}

/// The versions of one message type that this build reads and writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Support {
    pub name: &'static str,
    /// The lowest version this build still writes and reads.
    pub lowest: u16,
    /// The highest version this build writes and reads.
    pub highest: u16,
}

/// The network message types this build knows.
pub const SUPPORTED: [Support; 4] = [
    Support {
        name: HostToHubV1::TYPE,
        lowest: 1,
        highest: HostToHubV1::VERSION,
    },
    Support {
        name: HubToHostV1::TYPE,
        lowest: 1,
        highest: HubToHostV1::VERSION,
    },
    Support {
        name: UiToHubV1::TYPE,
        lowest: 1,
        highest: UiToHubV1::VERSION,
    },
    Support {
        name: HubToUiV1::TYPE,
        lowest: 1,
        highest: HubToUiV1::VERSION,
    },
];

/// The types a session between a host's relay and the hub needs.
pub const HOST_SESSION: [&str; 2] = [HostToHubV1::TYPE, HubToHostV1::TYPE];

/// The types a session between a UI and the hub needs.
pub const UI_SESSION: [&str; 2] = [UiToHubV1::TYPE, HubToUiV1::TYPE];

impl HelloV1 {
    /// The hello of this build for the session with `handshake` hash.
    pub fn new(
        own: &[Support],
        handshake: &[u8; 32],
        head: Option<ManifestHead>,
        clock_ms: u64,
    ) -> Result<HelloV1, String> {
        let mut versions = BTreeMap::new();
        for s in own {
            versions.insert(TypeName::new(s.name)?, s.highest);
        }
        Ok(HelloV1 {
            handshake: Hash(*handshake),
            versions,
            head,
            clock_ms,
        })
    }

    /// Checks the limits and that the hello is bound to the session with
    /// `handshake` hash.
    pub fn verify(&self, handshake: &[u8; 32]) -> Result<(), HelloError> {
        if self.versions.len() > MAX_HELLO_TYPES {
            return Err(HelloError::TooManyTypes);
        }
        if self.versions.values().any(|&v| v == 0) {
            return Err(HelloError::ZeroVersion);
        }
        // Not secret, but compared in full: no early exit to measure.
        let diff = self
            .handshake
            .0
            .iter()
            .zip(handshake)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff != 0 {
            return Err(HelloError::WrongSession);
        }
        Ok(())
    }

    /// The absolute difference between the sender's clock and `own_ms`.
    pub fn skew_ms(&self, own_ms: u64) -> u64 {
        self.clock_ms.abs_diff(own_ms)
    }
}

/// The version to write of each type, the result of [`negotiate`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Negotiated {
    versions: BTreeMap<&'static str, u16>,
    too_old: Vec<&'static str>,
}

impl Negotiated {
    /// The version both sides write of `name`; None if the peer does not
    /// know the type or its version is too old.
    pub fn version(&self, name: &str) -> Option<u16> {
        self.versions.get(name).copied()
    }

    /// The types that are not needed by this session and that the peer
    /// knows only in a version that is too old.
    pub fn too_old(&self) -> &[&'static str] {
        &self.too_old
    }
}

/// Checks the peer's hello against the session with `handshake` hash and
/// gives the version to write of each type: `min(own, peer)`.
///
/// Every type in `required` must be in `own`, be known to the peer and
/// have a common version, else the session fails. Other types of `own`
/// that the peer does not know are left out; those the peer knows only in
/// a version that is too old are in [`Negotiated::too_old`]. Types the
/// peer names that this build does not know are ignored.
pub fn negotiate(
    own: &[Support],
    required: &[&'static str],
    peer: &HelloV1,
    handshake: &[u8; 32],
) -> Result<Negotiated, HelloError> {
    peer.verify(handshake)?;
    let mut out = Negotiated::default();
    for name in required {
        if !own.iter().any(|s| s.name == *name) {
            return Err(HelloError::Missing(name));
        }
    }
    for s in own {
        let needed = required.contains(&s.name);
        let peer_version = TypeName::new(s.name)
            .ok()
            .and_then(|n| peer.versions.get(&n).copied());
        let Some(p) = peer_version else {
            if needed {
                return Err(HelloError::Missing(s.name));
            }
            continue;
        };
        let v = s.highest.min(p);
        if v < s.lowest {
            if needed {
                return Err(HelloError::TooOld {
                    name: s.name,
                    peer: p,
                });
            }
            out.too_old.push(s.name);
            continue;
        }
        out.versions.insert(s.name, v);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::{Cbor, decodes, encodes, every_version_has_a_file};

    const HH: [u8; 32] = [0x11; 32];

    fn hellos() -> Vec<HelloV1> {
        let mut full = HelloV1::new(
            &SUPPORTED,
            &HH,
            Some(ManifestHead {
                seq: u64::MAX,
                hash: Hash([0xee; 32]),
            }),
            u64::MAX,
        )
        .unwrap();
        full.versions
            .insert(TypeName::new("sockowl/net/future").unwrap(), u16::MAX);
        let empty = HelloV1 {
            handshake: Hash([0; 32]),
            versions: BTreeMap::new(),
            head: None,
            clock_ms: 0,
        };
        vec![full, empty]
    }

    #[test]
    fn every_hello_version_has_a_file() {
        every_version_has_a_file::<Cbor>(HelloV1::TYPE, HelloV1::VERSION).unwrap();
    }

    #[test]
    fn hello_files_decode() {
        decodes::<Cbor, HelloV1, _>(&hellos()).unwrap();
    }

    #[test]
    fn hello_encodes_to_its_file() {
        encodes::<Cbor, _>(&hellos()).unwrap();
    }

    fn peer(versions: &[(&str, u16)]) -> HelloV1 {
        HelloV1 {
            handshake: Hash(HH),
            versions: versions
                .iter()
                .map(|(n, v)| (TypeName::new(n).unwrap(), *v))
                .collect(),
            head: None,
            clock_ms: 0,
        }
    }

    const OWN: [Support; 2] = [
        Support {
            name: "sockowl/net/a",
            lowest: 2,
            highest: 4,
        },
        Support {
            name: "sockowl/net/b",
            lowest: 1,
            highest: 1,
        },
    ];

    #[test]
    fn each_side_writes_the_lower_version() {
        let n = negotiate(
            &OWN,
            &["sockowl/net/a"],
            &peer(&[("sockowl/net/a", 9), ("sockowl/net/b", 1), ("x/y", 3)]),
            &HH,
        )
        .unwrap();
        assert_eq!(n.version("sockowl/net/a"), Some(4));
        assert_eq!(n.version("sockowl/net/b"), Some(1));
        assert_eq!(n.version("x/y"), None);
        let n = negotiate(&OWN, &[], &peer(&[("sockowl/net/a", 3)]), &HH).unwrap();
        assert_eq!(n.version("sockowl/net/a"), Some(3));
        assert_eq!(n.version("sockowl/net/b"), None);
    }

    #[test]
    fn a_needed_type_must_be_known_and_new_enough() {
        let need = ["sockowl/net/a"];
        assert_eq!(
            negotiate(&OWN, &need, &peer(&[("sockowl/net/b", 1)]), &HH),
            Err(HelloError::Missing("sockowl/net/a"))
        );
        assert_eq!(
            negotiate(&OWN, &need, &peer(&[("sockowl/net/a", 1)]), &HH),
            Err(HelloError::TooOld {
                name: "sockowl/net/a",
                peer: 1
            })
        );
        // Not needed: left out and listed.
        let n = negotiate(&OWN, &[], &peer(&[("sockowl/net/a", 1)]), &HH).unwrap();
        assert_eq!(n.version("sockowl/net/a"), None);
        assert_eq!(n.too_old(), ["sockowl/net/a"]);
        // A needed type this build does not know is a bug of the caller.
        assert_eq!(
            negotiate(&OWN, &["sockowl/net/c"], &peer(&[]), &HH),
            Err(HelloError::Missing("sockowl/net/c"))
        );
    }

    /// A hello with lower versions, taken from another session (or with
    /// a changed hash), cannot force a downgrade.
    #[test]
    fn a_forced_downgrade_fails_the_handshake_hash_check() {
        let mut old = peer(&[("sockowl/net/a", 2)]);
        old.handshake = Hash([0x22; 32]);
        assert_eq!(
            negotiate(&OWN, &[], &old, &HH),
            Err(HelloError::WrongSession)
        );
        let mut flipped = peer(&[("sockowl/net/a", 2)]);
        flipped.handshake.0[31] ^= 1;
        assert_eq!(
            negotiate(&OWN, &[], &flipped, &HH),
            Err(HelloError::WrongSession)
        );
        // The same hello for this session is fine.
        assert!(negotiate(&OWN, &[], &peer(&[("sockowl/net/a", 2)]), &HH).is_ok());
    }

    #[test]
    fn hello_limits() {
        let mut h = peer(&[]);
        for i in 0..=MAX_HELLO_TYPES {
            h.versions
                .insert(TypeName::new(&format!("t/{i}")).unwrap(), 1);
        }
        assert_eq!(h.verify(&HH), Err(HelloError::TooManyTypes));
        // The decoder stops at the first type over the limit.
        let raw = crate::cbor::to_vec(&h).unwrap();
        assert!(crate::cbor::from_slice::<HelloV1>(&raw).is_err());
        h.versions.pop_last();
        let raw = crate::cbor::to_vec(&h).unwrap();
        assert_eq!(crate::cbor::from_slice::<HelloV1>(&raw).unwrap(), h);
        let zero = peer(&[("sockowl/net/a", 0)]);
        assert_eq!(zero.verify(&HH), Err(HelloError::ZeroVersion));
        for bad in ["", "/a", "a/", "a//b", "A/b", "a b", "ä", &"a".repeat(65)] {
            assert!(TypeName::new(bad).is_err(), "{bad:?}");
        }
        let raw = crate::cbor::to_vec(&("sockowl/Net", 1u16)).unwrap();
        assert!(crate::cbor::from_slice::<(TypeName, u16)>(&raw).is_err());
    }

    #[test]
    fn clock_skew() {
        let mut h = peer(&[]);
        h.clock_ms = 1_000_000;
        assert_eq!(h.skew_ms(1_060_000), MAX_CLOCK_SKEW_MS);
        assert_eq!(h.skew_ms(900_000), 100_000);
    }

    #[test]
    fn the_supported_types_have_valid_names_and_ranges() {
        let h = HelloV1::new(&SUPPORTED, &HH, None, 0).unwrap();
        assert_eq!(h.versions.len(), SUPPORTED.len());
        for s in SUPPORTED {
            assert!(1 <= s.lowest && s.lowest <= s.highest, "{s:?}");
        }
        for need in HOST_SESSION.iter().chain(&UI_SESSION) {
            assert!(SUPPORTED.iter().any(|s| s.name == *need));
        }
        let n = negotiate(&SUPPORTED, &HOST_SESSION, &h, &HH).unwrap();
        assert_eq!(n.version(HostToHubV1::TYPE), Some(1));
    }
}
