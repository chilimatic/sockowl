//! The fleet manifest: member entries and the static genesis.
//!
//! The genesis is the first version of the manifest. It is one
//! deterministic CBOR map ([`GenesisV1`]), signed with its own context
//! `sockowl/genesis/v1` by the controller key of the only controller it
//! names. It has no fleet yet, so its `fleet` is [`Hash::ZERO`] (no other
//! context accepts a zero fleet). The
//! BLAKE3 hash of its map bytes is the fleet fingerprint; every other
//! signed structure of the fleet carries that fingerprint.
//!
//! A [`Genesis`] cannot change: it is made only by [`Genesis::sign`] or
//! from signed bytes through [`UnpinnedGenesis::pin`], keeps the bytes as
//! they were signed, and gives its content out only by shared reference.
//!
//! A genesis read from bytes is an [`UnpinnedGenesis`] first: its
//! signature checks, but anyone can sign a genesis that names their own
//! key. Trust comes only from the fingerprint pinned out of band, so the
//! only way from bytes to a [`Genesis`] is [`UnpinnedGenesis::pin`] with
//! that fingerprint.
//!
//! ```compile_fail
//! fn change(g: &sockowl_fleet::manifest::Genesis) {
//!     g.manifest().members.clear();
//! }
//! ```
//!
//! In phase 1 the genesis was the whole manifest (the allowlist of the
//! minimal hub). From phase 1b the chain of [`crate::chain`] grows on top
//! of it with change structures (`{ctx, fleet, id, expiry, pre, diff}`);
//! the state they hold (member states, the floor, removed keys, later
//! attestations, suspensions and objections) is not part of the genesis.

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use sockowl_proto::cbor::{self, Bytes, CborError, Signed};
use sockowl_proto::event::ActorId;
use sockowl_proto::{Hash, Versioned};
use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use crate::keys::x25519_low_order;
use crate::sign::{self, Context, KeyKind, PublicKey, SecretKey, SignError};

/// Most members in one manifest.
pub const MAX_MEMBERS: usize = 1024;

/// Most hub addresses.
pub const MAX_HUB_ADDRS: usize = 3;

/// A public key: 32 bytes. In CBOR a byte string, in text (the members
/// file) 64 hex digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key32(pub [u8; 32]);

impl Key32 {
    pub fn hex(&self) -> String {
        cbor::hex(&self.0)
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key32({})", self.hex())
    }
}

impl Serialize for Key32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            return s.serialize_str(&self.hex());
        }
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Key32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Key32;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("32 bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Key32, E> {
                Ok(Key32(
                    v.try_into()
                        .map_err(|_| E::invalid_length(v.len(), &self))?,
                ))
            }
        }
        if d.is_human_readable() {
            let text = String::deserialize(d)?;
            let ok =
                text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            if !ok {
                return Err(de::Error::custom("key: not 64 lowercase hex digits"));
            }
            let b = cbor::unhex(&text).ok_or_else(|| de::Error::custom("key: not hex"))?;
            return Ok(Key32(
                b.try_into()
                    .map_err(|_| de::Error::custom("key: not 32 bytes"))?,
            ));
        }
        d.deserialize_bytes(V)
    }
}

/// A hub address: an IP address, the port is fixed. In CBOR a byte
/// string of 4 (IPv4) or 16 (IPv6) bytes, in text the usual form.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct HubAddr(pub IpAddr);

impl Serialize for HubAddr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            return s.serialize_str(&self.0.to_string());
        }
        match self.0 {
            IpAddr::V4(a) => s.serialize_bytes(&a.octets()),
            IpAddr::V6(a) => s.serialize_bytes(&a.octets()),
        }
    }
}

impl<'de> Deserialize<'de> for HubAddr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = HubAddr;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("4 or 16 bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<HubAddr, E> {
                if let Ok(a) = <[u8; 4]>::try_from(v) {
                    return Ok(HubAddr(IpAddr::from(a)));
                }
                if let Ok(a) = <[u8; 16]>::try_from(v) {
                    return Ok(HubAddr(IpAddr::from(a)));
                }
                Err(E::invalid_length(v.len(), &self))
            }
        }
        if d.is_human_readable() {
            let text = String::deserialize(d)?;
            return text
                .parse()
                .map(HubAddr)
                .map_err(|_| de::Error::custom(format!("not an IP address: {text:?}")));
        }
        d.deserialize_bytes(V)
    }
}

/// What a member is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemberKind {
    Host,
    User,
    Hub,
}

/// The role of a member. See "Who may change rules" in the design.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Hosts and the hub.
    None,
    /// A person who gets snapshots and logs only.
    View,
    /// A controller.
    Control,
    /// An aggregator (phase 3b): a host that forwards other hosts.
    Forwarder,
}

/// The binding level of a member. Only `file` exists now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BindingLevel {
    File,
}

/// The binding of a member to its machine (see "Binding and
/// re-registration" in the design).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingV1 {
    pub level: BindingLevel,
    pub fingerprint: Hash,
}

/// One member of the manifest. Every key is always written; a field that
/// a member does not use is `null` or an empty list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberV1 {
    pub name: ActorId,
    pub kind: MemberKind,
    pub role: Role,
    /// The separate right to start packet captures. Users only.
    pub capture: bool,
    /// Noise static public key (X25519). Every member has one.
    pub noise: Key32,
    /// Host key (Ed25519). Hosts only.
    pub host_key: Option<Key32>,
    /// Request key (Ed25519). Users only.
    pub request_key: Option<Key32>,
    /// Controller key (Ed25519). Controllers only.
    pub controller_key: Option<Key32>,
    /// Data key (X25519, HPKE). Controllers only.
    pub data_key: Option<Key32>,
    /// Binding to the machine. Empty in phase 1.
    pub binding: Option<BindingV1>,
    /// End of the membership, ms since the Unix epoch. Hosts and users
    /// without `control` only; empty in phase 1.
    pub valid_until: Option<u64>,
    /// For a host: the aggregator it uses. Empty until phase 3b.
    pub aggregator: Option<ActorId>,
    /// For an aggregator: the hosts it may forward. Empty until phase 3b.
    pub forwards: Vec<ActorId>,
    /// For the hub: its addresses (1 to [`MAX_HUB_ADDRS`]).
    pub addrs: Vec<HubAddr>,
}

impl Versioned for MemberV1 {
    const TYPE: &'static str = "sockowl/manifest/member";
    const VERSION: u16 = 1;
}

/// The genesis: the first version of the manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisV1 {
    /// Always `sockowl/genesis/v1`.
    pub ctx: Context,
    /// Always [`Hash::ZERO`]: the fleet is the hash of this map.
    pub fleet: Hash,
    /// When `fleet init` made it, ms since the Unix epoch.
    pub issued_at: u64,
    /// The recovery public key (Ed25519).
    pub recovery: Key32,
    /// Sorted by name, names unique.
    pub members: Vec<MemberV1>,
}

impl Versioned for GenesisV1 {
    const TYPE: &'static str = "sockowl/manifest/genesis";
    const VERSION: u16 = 1;
}

/// The genesis file: the signed map bytes and the signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisFileV1 {
    pub manifest: Bytes,
    pub sig: Bytes,
}

impl Versioned for GenesisFileV1 {
    const TYPE: &'static str = "sockowl/manifest/genesis-file";
    const VERSION: u16 = 1;
}

/// Why a manifest was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// The content breaks a rule of the manifest.
    Invalid(String),
    /// The fingerprint is not the pinned one.
    WrongFleet,
    Sign(SignError),
    Cbor(CborError),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestError::Invalid(s) => write!(f, "manifest: {s}"),
            ManifestError::WrongFleet => f.write_str("manifest: not the pinned fleet"),
            ManifestError::Sign(e) => write!(f, "manifest: {e}"),
            ManifestError::Cbor(e) => write!(f, "manifest: {e}"),
        }
    }
}

impl std::error::Error for ManifestError {}

impl From<SignError> for ManifestError {
    fn from(e: SignError) -> Self {
        ManifestError::Sign(e)
    }
}

impl From<CborError> for ManifestError {
    fn from(e: CborError) -> Self {
        ManifestError::Cbor(e)
    }
}

pub(crate) fn invalid<T>(msg: String) -> Result<T, ManifestError> {
    Err(ManifestError::Invalid(msg))
}

/// Checks an Ed25519 public key of `kind`: a valid point, not of small
/// order.
fn check_ed25519(kind: KeyKind, key: &Key32, what: &str) -> Result<(), ManifestError> {
    PublicKey::from_bytes(kind, &key.0)
        .map(|_| ())
        .map_err(|_| ManifestError::Invalid(format!("{what}: invalid or weak Ed25519 key")))
}

/// Checks an X25519 public key: not zero, not of low order.
fn check_x25519(key: &Key32, what: &str) -> Result<(), ManifestError> {
    if x25519_low_order(&key.0) {
        return invalid(format!("{what}: weak X25519 key"));
    }
    Ok(())
}

/// Checks one hub address: a single unicast address, one form only.
///
/// Loopback (127.0.0.0/8, `::1`) is refused: on every host it names the
/// host itself, so a guard entry and the relay's `IPAddressAllow` would
/// open the local machine, not the hub. Link-local (169.254.0.0/16,
/// `fe80::/10`) is refused too: it is only valid with an interface, which
/// the manifest cannot carry, and it names a different machine on each
/// link.
fn check_addr(a: &HubAddr, what: &str) -> Result<(), ManifestError> {
    let bad = match a.0 {
        IpAddr::V4(v) => {
            v.is_unspecified()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_loopback()
                || v.is_link_local()
        }
        IpAddr::V6(v) => {
            v.is_unspecified()
                || v.is_multicast()
                || v.to_ipv4_mapped().is_some()
                || v.is_loopback()
                || v.is_unicast_link_local()
        }
    };
    if bad {
        return invalid(format!(
            "{what}: {} is not a global or private unicast address (no loopback, no link-local; write IPv4 as IPv4)",
            a.0
        ));
    }
    Ok(())
}

/// Checks which fields a member may use, and its keys.
pub(crate) fn check_member(m: &MemberV1) -> Result<(), ManifestError> {
    let who = format!("member {}", m.name.as_str());
    let has = |k: &Option<Key32>| k.is_some();
    // Which of host_key, request_key, controller_key and data_key must be
    // set; the others must be empty.
    let keys: [bool; 4] = match (m.kind, m.role) {
        (MemberKind::Host, Role::None | Role::Forwarder) => [true, false, false, false],
        (MemberKind::User, Role::View) => [false, true, false, false],
        (MemberKind::User, Role::Control) => [false, true, true, true],
        (MemberKind::Hub, Role::None) => [false, false, false, false],
        (kind, role) => return invalid(format!("{who}: a {kind:?} cannot have role {role:?}")),
    };
    let got = [
        has(&m.host_key),
        has(&m.request_key),
        has(&m.controller_key),
        has(&m.data_key),
    ];
    let names = ["host_key", "request_key", "controller_key", "data_key"];
    for i in 0..4 {
        if got[i] != keys[i] {
            let need = if keys[i] { "needs" } else { "may not have" };
            return invalid(format!("{who}: a {:?} {need} {}", m.kind, names[i]));
        }
    }
    check_x25519(&m.noise, &format!("{who} noise"))?;
    if let Some(k) = &m.host_key {
        check_ed25519(KeyKind::Host, k, &format!("{who} host_key"))?;
    }
    if let Some(k) = &m.request_key {
        check_ed25519(KeyKind::Request, k, &format!("{who} request_key"))?;
    }
    if let Some(k) = &m.controller_key {
        check_ed25519(KeyKind::Controller, k, &format!("{who} controller_key"))?;
        // One key would sign both halves of a write that is not narrowing
        // (the S23 review). The check of keys used twice in the manifest
        // finds it too; this one names the reason.
        if m.request_key.as_ref() == Some(k) {
            return invalid(format!(
                "{who}: request_key and controller_key are the same key"
            ));
        }
    }
    if let Some(k) = &m.data_key {
        check_x25519(k, &format!("{who} data_key"))?;
    }
    if m.capture && m.kind != MemberKind::User {
        return invalid(format!("{who}: only users may have the capture right"));
    }
    let may_expire = matches!(
        (m.kind, m.role),
        (MemberKind::Host, Role::None | Role::Forwarder) | (MemberKind::User, Role::View)
    );
    if m.valid_until.is_some() && !may_expire {
        return invalid(format!(
            "{who}: valid_until is for hosts and users without control"
        ));
    }
    if m.aggregator.is_some() && !(m.kind == MemberKind::Host && m.role == Role::None) {
        return invalid(format!("{who}: only a host may name an aggregator"));
    }
    if !m.forwards.is_empty() && m.role != Role::Forwarder {
        return invalid(format!("{who}: only a forwarder may forward hosts"));
    }
    if m.forwards.len() > MAX_MEMBERS || !m.forwards.is_sorted_by(|a, b| a < b) {
        return invalid(format!("{who}: forwards must be sorted and unique"));
    }
    if m.kind == MemberKind::Hub {
        if m.addrs.is_empty() || m.addrs.len() > MAX_HUB_ADDRS {
            return invalid(format!("{who}: a hub has 1 to {MAX_HUB_ADDRS} addresses"));
        }
        let unique: BTreeSet<_> = m.addrs.iter().collect();
        if unique.len() != m.addrs.len() {
            return invalid(format!("{who}: an address is given twice"));
        }
        for a in &m.addrs {
            check_addr(a, &who)?;
        }
    } else if !m.addrs.is_empty() {
        return invalid(format!("{who}: only the hub has addresses"));
    }
    Ok(())
}

/// Every key of a member: its Noise key and the keys it has of host,
/// request, controller and data key.
pub(crate) fn member_keys(m: &MemberV1) -> impl Iterator<Item = Key32> {
    [
        Some(m.noise),
        m.host_key,
        m.request_key,
        m.controller_key,
        m.data_key,
    ]
    .into_iter()
    .flatten()
}

/// Checks the names that members give of each other: the aggregator of
/// a host is a forwarder, and a forwarder forwards hosts. `members` are
/// the members in force (in the chain: not removed).
pub(crate) fn check_refs(members: &[&MemberV1]) -> Result<(), ManifestError> {
    let names: std::collections::BTreeMap<&ActorId, &MemberV1> =
        members.iter().map(|m| (&m.name, *m)).collect();
    let by_name = |n: &ActorId| names.get(n);
    for m in members {
        if let Some(a) = &m.aggregator
            && by_name(a).is_none_or(|x| x.role != Role::Forwarder)
        {
            return invalid(format!(
                "member {}: aggregator {} is not a forwarder",
                m.name.as_str(),
                a.as_str()
            ));
        }
        for h in &m.forwards {
            if by_name(h).is_none_or(|x| x.kind != MemberKind::Host || x.role != Role::None) {
                return invalid(format!(
                    "member {}: {} is not a host it may forward",
                    m.name.as_str(),
                    h.as_str()
                ));
            }
        }
    }
    Ok(())
}

/// Checks every rule of a genesis except the signature.
pub fn check_genesis(g: &GenesisV1) -> Result<(), ManifestError> {
    if g.ctx != Context::Genesis {
        return Err(SignError::WrongContext.into());
    }
    if g.fleet != Hash::ZERO {
        return Err(SignError::WrongFleet.into());
    }
    if g.members.is_empty() || g.members.len() > MAX_MEMBERS {
        return invalid(format!("1 to {MAX_MEMBERS} members"));
    }
    if !g.members.is_sorted_by(|a, b| a.name < b.name) {
        return invalid("members must be sorted by name, names unique".into());
    }
    check_ed25519(KeyKind::Recovery, &g.recovery, "recovery key")?;
    let mut keys = BTreeSet::from([g.recovery]);
    for m in &g.members {
        check_member(m)?;
        for k in member_keys(m) {
            if !keys.insert(k) {
                return invalid(format!(
                    "member {}: key {} is used twice",
                    m.name.as_str(),
                    k.hex()
                ));
            }
        }
    }
    let all: Vec<&MemberV1> = g.members.iter().collect();
    check_refs(&all)?;
    let count = |f: &dyn Fn(&MemberV1) -> bool| g.members.iter().filter(|m| f(m)).count();
    if count(&|m| m.role == Role::Control) != 1 {
        return invalid("the genesis names exactly one controller".into());
    }
    if count(&|m| m.kind == MemberKind::Hub) != 1 {
        return invalid("the genesis names exactly one hub".into());
    }
    Ok(())
}

/// The controller of a checked genesis and its controller key.
fn controller(g: &GenesisV1) -> Result<PublicKey, ManifestError> {
    let key = g
        .members
        .iter()
        .find(|m| m.role == Role::Control)
        .and_then(|m| m.controller_key)
        .ok_or_else(|| ManifestError::Invalid("no controller key".into()))?;
    Ok(PublicKey::from_bytes(KeyKind::Controller, &key.0)?)
}

/// A signed genesis that was checked. It cannot change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Genesis {
    body: Signed<GenesisV1>,
    sig: [u8; 64],
    fingerprint: Hash,
}

impl Genesis {
    /// Makes and signs the genesis. `members` is sorted by name here; the
    /// controller among them must have the controller key of `key`.
    pub fn sign(
        issued_at: u64,
        recovery: Key32,
        mut members: Vec<MemberV1>,
        key: &SecretKey,
    ) -> Result<Genesis, ManifestError> {
        members.sort_by(|a, b| a.name.cmp(&b.name));
        let g = GenesisV1 {
            ctx: Context::Genesis,
            fleet: Hash::ZERO,
            issued_at,
            recovery,
            members,
        };
        check_genesis(&g)?;
        if key.kind() != KeyKind::Controller || controller(&g)? != key.public() {
            return invalid("the genesis is signed by the key of its controller".into());
        }
        let (body, sig) = sign::sign(key, g)?.into_parts();
        let fingerprint = Hash::of(body.raw());
        Ok(Genesis {
            body,
            sig,
            fingerprint,
        })
    }

    /// Checks a genesis as received: the rules of [`check_genesis`] and
    /// the signature of the controller it names. Not pinned.
    fn check_signed(raw: Vec<u8>, sig: &[u8]) -> Result<Genesis, ManifestError> {
        let g: GenesisV1 = cbor::from_slice(&raw)?;
        check_genesis(&g)?;
        let key = controller(&g)?;
        let sig: [u8; 64] = sig.try_into().map_err(|_| SignError::BadSignature)?;
        let body = sign::verify::<GenesisV1>(&key, Context::Genesis, &Hash::ZERO, raw, &sig)?;
        let fingerprint = Hash::of(body.raw());
        Ok(Genesis {
            body,
            sig,
            fingerprint,
        })
    }

    /// The bytes of the genesis file.
    pub fn to_file(&self) -> Result<Vec<u8>, ManifestError> {
        Ok(cbor::to_vec(&GenesisFileV1 {
            manifest: Bytes(self.body.raw().to_vec()),
            sig: Bytes(self.sig.to_vec()),
        })?)
    }

    /// The fleet fingerprint: the hash of the signed map bytes.
    pub fn fingerprint(&self) -> Hash {
        self.fingerprint
    }

    /// The signed map bytes.
    pub fn raw(&self) -> &[u8] {
        self.body.raw()
    }

    pub fn sig(&self) -> &[u8; 64] {
        &self.sig
    }

    pub fn manifest(&self) -> &GenesisV1 {
        self.body.value()
    }
}

/// A genesis read from bytes whose rules and signature check, but whose
/// fingerprint is not compared with the pinned fleet yet. It gives out
/// only its fingerprint (to show to a person who compares it) and
/// [`UnpinnedGenesis::pin`].
#[derive(Debug)]
pub struct UnpinnedGenesis(Genesis);

impl UnpinnedGenesis {
    /// Checks the rules of [`check_genesis`] and the signature of the
    /// controller the genesis names.
    pub fn verify(raw: Vec<u8>, sig: &[u8]) -> Result<UnpinnedGenesis, ManifestError> {
        Genesis::check_signed(raw, sig).map(UnpinnedGenesis)
    }

    /// Reads a genesis file ([`GenesisFileV1`]) and checks it.
    pub fn from_file(bytes: &[u8]) -> Result<UnpinnedGenesis, ManifestError> {
        let f: Signed<GenesisFileV1> = Signed::decode(bytes.to_vec())?;
        let (_, f) = f.into_parts();
        UnpinnedGenesis::verify(f.manifest.0, &f.sig.0)
    }

    /// The fingerprint, to show. Never a reason to trust the genesis.
    pub fn fingerprint(&self) -> Hash {
        self.0.fingerprint
    }

    /// The genesis, if its fingerprint is the pinned `fleet`.
    pub fn pin(self, fleet: &Hash) -> Result<Genesis, ManifestError> {
        if self.0.fingerprint != *fleet {
            return Err(ManifestError::WrongFleet);
        }
        Ok(self.0)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::keyfile::Secret;
    use crate::keys::x25519_public;
    use crate::sign::tests::fixed_file;

    pub(crate) fn ed(kind: KeyKind, seed: u8) -> SecretKey {
        SecretKey::new(kind, &Secret::from_bytes([seed; 32])).unwrap()
    }

    pub(crate) fn edk(kind: KeyKind, seed: u8) -> Key32 {
        Key32(ed(kind, seed).public().to_bytes())
    }

    pub(crate) fn xk(seed: u8) -> Key32 {
        Key32(x25519_public(&Secret::from_bytes([seed; 32])))
    }

    fn id(s: &str) -> ActorId {
        ActorId::new(s).unwrap()
    }

    pub(crate) fn empty(name: &str, kind: MemberKind, role: Role, noise: Key32) -> MemberV1 {
        MemberV1 {
            name: id(name),
            kind,
            role,
            capture: false,
            noise,
            host_key: None,
            request_key: None,
            controller_key: None,
            data_key: None,
            binding: None,
            valid_until: None,
            aggregator: None,
            forwards: Vec::new(),
            addrs: Vec::new(),
        }
    }

    /// Fixed members from fixed seeds: a controller, a hub, two hosts.
    pub(crate) fn members() -> Vec<MemberV1> {
        let mut ctl = empty("laptop-j", MemberKind::User, Role::Control, xk(0x01));
        ctl.capture = true;
        ctl.request_key = Some(edk(KeyKind::Request, 0x02));
        ctl.controller_key = Some(edk(KeyKind::Controller, 0x03));
        ctl.data_key = Some(xk(0x04));
        let mut hub = empty("hub", MemberKind::Hub, Role::None, xk(0x05));
        hub.addrs = vec![
            HubAddr("192.0.2.10".parse().unwrap()),
            HubAddr("2001:db8::10".parse().unwrap()),
        ];
        let mut web1 = empty("web1", MemberKind::Host, Role::None, xk(0x06));
        web1.host_key = Some(edk(KeyKind::Host, 0x07));
        let mut db1 = empty("db1", MemberKind::Host, Role::None, xk(0x08));
        db1.host_key = Some(edk(KeyKind::Host, 0x09));
        vec![web1, ctl, hub, db1]
    }

    const ISSUED: u64 = 1_798_329_600_000;

    pub(crate) fn genesis() -> Genesis {
        Genesis::sign(
            ISSUED,
            edk(KeyKind::Recovery, 0x0a),
            members(),
            &ed(KeyKind::Controller, 0x03),
        )
        .unwrap()
    }

    fn check(f: impl FnOnce(&mut GenesisV1)) -> Result<(), ManifestError> {
        let mut g = genesis().manifest().clone();
        f(&mut g);
        check_genesis(&g)
    }

    fn err(r: Result<(), ManifestError>) -> String {
        match r {
            Err(ManifestError::Invalid(s)) => s,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn golden_genesis_with_fixed_keys() {
        let g = genesis();
        let text = format!(
            "{}\n{}\n{}\n",
            cbor::hex(g.raw()),
            cbor::hex(g.sig()),
            ed(KeyKind::Controller, 0x03).public().hex()
        );
        fixed_file("sockowl/manifest/genesis/v1.signed.hex", text.as_bytes());
        fixed_file(
            "sockowl/manifest/genesis-file/v1.hex",
            format!("{}\n", cbor::hex(&g.to_file().unwrap())).as_bytes(),
        );
        assert_eq!(g.fingerprint(), Hash::of(g.raw()));
        // Same input, same bytes.
        assert_eq!(genesis().raw(), g.raw());
        // Sorted by name, whatever the input order.
        let names: Vec<_> = g
            .manifest()
            .members
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        assert_eq!(names, ["db1", "hub", "laptop-j", "web1"]);
    }

    #[test]
    fn golden_member_with_every_field() {
        let mut m = empty("agg1", MemberKind::Host, Role::Forwarder, xk(0x11));
        m.capture = true;
        m.host_key = Some(edk(KeyKind::Host, 0x12));
        // Not a valid member: the sample sets every field, so a changed
        // type changes the bytes.
        m.request_key = Some(edk(KeyKind::Request, 0x13));
        m.controller_key = Some(edk(KeyKind::Controller, 0x14));
        m.data_key = Some(xk(0x15));
        m.binding = Some(BindingV1 {
            level: BindingLevel::File,
            fingerprint: Hash::of(b"machine"),
        });
        m.valid_until = Some(u64::MAX);
        m.aggregator = Some(id("agg0"));
        m.forwards = vec![id("web1"), id("web2")];
        m.addrs = vec![HubAddr("198.51.100.1".parse().unwrap())];
        let bytes = cbor::to_vec(&m).unwrap();
        fixed_file(
            "sockowl/manifest/member/v1.cborhex",
            format!("{}\n", cbor::hex(&bytes)).as_bytes(),
        );
        let back: Signed<MemberV1> = Signed::decode(bytes).unwrap();
        assert_eq!(back.value(), &m);
    }

    #[test]
    fn signature_round_trips() {
        let g = genesis();
        let back = UnpinnedGenesis::verify(g.raw().to_vec(), g.sig()).unwrap();
        assert_eq!(back.fingerprint(), g.fingerprint());
        assert_eq!(back.pin(&g.fingerprint()).unwrap(), g);
        let file = UnpinnedGenesis::from_file(&g.to_file().unwrap()).unwrap();
        assert_eq!(file.pin(&g.fingerprint()).unwrap(), g);
    }

    #[test]
    fn a_changed_genesis_fails() {
        let g = genesis();
        // A flipped bit anywhere in the map or the signature.
        for at in [0, g.raw().len() / 2, g.raw().len() - 1] {
            let mut raw = g.raw().to_vec();
            raw[at] ^= 1;
            assert!(UnpinnedGenesis::verify(raw, g.sig()).is_err(), "byte {at}");
        }
        let mut sig = *g.sig();
        sig[10] ^= 1;
        assert_eq!(
            UnpinnedGenesis::verify(g.raw().to_vec(), &sig).unwrap_err(),
            ManifestError::Sign(SignError::BadSignature)
        );
        assert!(UnpinnedGenesis::verify(g.raw().to_vec(), &sig[..63]).is_err());
        // Another valid genesis is not the pinned fleet.
        let other = Genesis::sign(
            ISSUED + 1,
            edk(KeyKind::Recovery, 0x0a),
            members(),
            &ed(KeyKind::Controller, 0x03),
        )
        .unwrap();
        let unpinned = UnpinnedGenesis::verify(other.raw().to_vec(), other.sig()).unwrap();
        assert_eq!(
            unpinned.pin(&g.fingerprint()).unwrap_err(),
            ManifestError::WrongFleet
        );
        let file = UnpinnedGenesis::from_file(&other.to_file().unwrap()).unwrap();
        assert_eq!(
            file.pin(&g.fingerprint()).unwrap_err(),
            ManifestError::WrongFleet
        );
        // A genesis re-signed by another key with the same content keeps
        // the named controller, so the signature fails.
        let mut v = g.manifest().clone();
        v.issued_at += 1;
        let forged = sign::sign(&ed(KeyKind::Controller, 0x42), v).unwrap();
        assert_eq!(
            UnpinnedGenesis::verify(forged.raw().to_vec(), forged.sig()).unwrap_err(),
            ManifestError::Sign(SignError::BadSignature)
        );
    }

    #[test]
    fn only_the_controller_signs() {
        let wrong = Genesis::sign(
            ISSUED,
            edk(KeyKind::Recovery, 0x0a),
            members(),
            &ed(KeyKind::Controller, 0x42),
        );
        assert!(matches!(wrong, Err(ManifestError::Invalid(_))));
        // The recovery key may sign manifest changes, but not the
        // genesis.
        let rec = Genesis::sign(
            ISSUED,
            edk(KeyKind::Recovery, 0x0a),
            members(),
            &ed(KeyKind::Recovery, 0x03),
        );
        assert!(matches!(rec, Err(ManifestError::Invalid(_))));
    }

    #[test]
    fn weak_and_reused_keys_are_refused() {
        let mut low = [0u8; 32];
        low[0] = 1;
        let e = err(check(|g| g.members[3].noise = Key32(low)));
        assert!(e.contains("weak X25519"), "{e}");
        let e = err(check(|g| g.members[2].data_key = Some(Key32([0; 32]))));
        assert!(e.contains("weak X25519"), "{e}");
        let e = err(check(|g| g.members[3].host_key = Some(Key32(low))));
        assert!(e.contains("weak Ed25519"), "{e}");
        let e = err(check(|g| g.recovery = Key32(low)));
        assert!(e.contains("recovery"), "{e}");
        // The host key of db1 again as the host key of web1.
        let e = err(check(|g| g.members[3].host_key = g.members[0].host_key));
        assert!(e.contains("used twice"), "{e}");
        // The recovery key as a request key.
        let e = err(check(|g| g.members[2].request_key = Some(g.recovery)));
        assert!(e.contains("used twice"), "{e}");
        // One key as request key and controller key of the same member.
        let e = err(check(|g| {
            g.members[2].request_key = g.members[2].controller_key
        }));
        assert!(
            e.contains("request_key and controller_key are the same key"),
            "{e}"
        );
        let mut m = genesis().manifest().members[2].clone();
        m.request_key = m.controller_key;
        assert!(check_member(&m).is_err(), "also in a chain change");
    }

    /// A change to a valid genesis and the error it must give.
    type Case = (Box<dyn FnOnce(&mut GenesisV1)>, &'static str);

    #[test]
    fn fields_follow_kind_and_role() {
        let cases: Vec<Case> = vec![
            (Box::new(|g| g.members[0].host_key = None), "needs host_key"),
            (
                Box::new(|g| g.members[0].request_key = Some(edk(KeyKind::Request, 0x30))),
                "may not have request_key",
            ),
            (Box::new(|g| g.members[2].data_key = None), "needs data_key"),
            (
                Box::new(|g| g.members[0].role = Role::Control),
                "cannot have role",
            ),
            (
                Box::new(|g| g.members[1].role = Role::View),
                "cannot have role",
            ),
            (Box::new(|g| g.members[0].capture = true), "capture"),
            (
                Box::new(|g| g.members[2].valid_until = Some(1)),
                "valid_until",
            ),
            (Box::new(|g| g.members[1].addrs.clear()), "1 to 3"),
            (
                Box::new(|g| {
                    let a = g.members[1].addrs[0];
                    g.members[1].addrs.push(a)
                }),
                "twice",
            ),
            (
                Box::new(|g| {
                    g.members[1].addrs.extend([
                        HubAddr("10.0.0.1".parse().unwrap()),
                        HubAddr("10.0.0.2".parse().unwrap()),
                    ])
                }),
                "1 to 3",
            ),
            (
                Box::new(|g| {
                    g.members[1].addrs = vec![HubAddr("::ffff:192.0.2.1".parse().unwrap())]
                }),
                "unicast",
            ),
            (
                Box::new(|g| g.members[1].addrs = vec![HubAddr("0.0.0.0".parse().unwrap())]),
                "unicast",
            ),
            (
                Box::new(|g| g.members[1].addrs = vec![HubAddr("127.0.0.1".parse().unwrap())]),
                "unicast",
            ),
            (
                Box::new(|g| g.members[1].addrs = vec![HubAddr("127.8.9.1".parse().unwrap())]),
                "unicast",
            ),
            (
                Box::new(|g| g.members[1].addrs = vec![HubAddr("::1".parse().unwrap())]),
                "unicast",
            ),
            (
                Box::new(|g| g.members[1].addrs = vec![HubAddr("169.254.1.1".parse().unwrap())]),
                "unicast",
            ),
            (
                Box::new(|g| g.members[1].addrs = vec![HubAddr("fe80::1".parse().unwrap())]),
                "unicast",
            ),
            (
                Box::new(|g| g.members[0].addrs = vec![HubAddr("10.0.0.1".parse().unwrap())]),
                "only the hub",
            ),
            (
                Box::new(|g| g.members[0].aggregator = Some(id("web1"))),
                "not a forwarder",
            ),
            (
                Box::new(|g| g.members[0].forwards = vec![id("web1")]),
                "only a forwarder",
            ),
            (Box::new(|g| g.members.swap(0, 1)), "sorted"),
            (Box::new(|g| g.members[1].name = id("db1")), "sorted"),
            (
                Box::new(|g| {
                    g.members.remove(1);
                }),
                "exactly one hub",
            ),
        ];
        for (f, want) in cases {
            let e = err(check(f));
            assert!(e.contains(want), "{want}: {e}");
        }
    }
}
