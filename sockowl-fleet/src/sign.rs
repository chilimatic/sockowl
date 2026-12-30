//! Signed structures and the keys that sign them.
//!
//! A signed structure is a deterministic CBOR map ([`sockowl_proto::cbor`])
//! that always contains the keys `ctx` (the [`Context`] string) and
//! `fleet` (the fleet fingerprint, a [`Hash`]). Like every key they are in
//! canonical order, so they are not always the first two. The signature is
//! Ed25519 over the exact map bytes, as they were written or received. The
//! bytes are never encoded again to check a signature.
//!
//! Every key has a [`KeyKind`], and each kind may sign only its contexts
//! ([`KeyKind::contexts`]), so a host key cannot sign a manifest change.
//! Signing and checking both enforce this.
//!
//! Events: the `sig` of an [`EnvelopeV1`] is Ed25519 over the envelope
//! encoded with `sig` set to null. The `body` of a signed event is itself a
//! signed structure: its `ctx` gives the context, and the reader checks its
//! `ctx` and `fleet` and the key kind as for any signed structure. See
//! [`sign_event`] and [`verify_event`].

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::de::{self, DeserializeOwned, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use sockowl_proto::Hash;
use sockowl_proto::cbor::{self, Bytes, CborError, Signed};
use sockowl_proto::event::{EnvelopeV1, Event};
use std::fmt;

use crate::keyfile::Secret;

/// The context of a signed structure: its type and version, as in the
/// table "Signed structures" of the design. In CBOR it is the string, for
/// example `sockowl/manifest/v1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Context {
    /// A manifest change: diff, suspension, objection, veto, resolution.
    Manifest,
    /// A removal in the frozen minimal format.
    Remove,
    /// A liveness attestation of a controller.
    Alive,
    /// A local approval or rejection of a change on a host.
    Approval,
    /// A join request of a new host or user.
    Join,
    /// One ledger entry.
    Ledger,
    /// A conflict answer with the current rule set.
    Conflict,
    /// The baseline after `AcceptBaseline` or an applied write.
    Baseline,
    /// A state statement of a host.
    State,
    /// One write request.
    Write,
    /// A head beacon.
    Beacon,
    /// An ack with revision and manifest head.
    Ack,
    /// An `expected` mark for a finding.
    Expected,
    /// Acceptance of a new model or reference model.
    Model,
    /// The genesis manifest: the first version, signed by the first
    /// controller. Its `fleet` is [`Hash::ZERO`], because the fleet is its
    /// hash; every other context needs a fleet that is not zero.
    Genesis,
}

impl Context {
    /// Every context, in the order of the design table.
    pub const ALL: [Context; 15] = [
        Context::Manifest,
        Context::Remove,
        Context::Alive,
        Context::Approval,
        Context::Join,
        Context::Ledger,
        Context::Conflict,
        Context::Baseline,
        Context::State,
        Context::Write,
        Context::Beacon,
        Context::Ack,
        Context::Expected,
        Context::Model,
        Context::Genesis,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Context::Manifest => "sockowl/manifest/v1",
            Context::Remove => "sockowl/remove/v1",
            Context::Alive => "sockowl/alive/v1",
            Context::Approval => "sockowl/approval/v1",
            Context::Join => "sockowl/join/v1",
            Context::Ledger => "sockowl/ledger/v1",
            Context::Conflict => "sockowl/conflict/v1",
            Context::Baseline => "sockowl/baseline/v1",
            Context::State => "sockowl/state/v1",
            Context::Write => "sockowl/write/v1",
            Context::Beacon => "sockowl/beacon/v1",
            Context::Ack => "sockowl/ack/v1",
            Context::Expected => "sockowl/expected/v1",
            Context::Model => "sockowl/model/v1",
            Context::Genesis => "sockowl/genesis/v1",
        }
    }

    pub fn parse(s: &str) -> Option<Context> {
        Context::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

impl Serialize for Context {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Context {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Context::parse(&s).ok_or_else(|| de::Error::custom(format!("unknown context {s:?}")))
    }
}

/// What a key is for. See "Keys and who holds them" in the design.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyKind {
    /// The host key (Ed25519) of `sockowld`.
    Host,
    /// The request key (Ed25519) of a controller person.
    Request,
    /// The controller key (Ed25519) of a controller person.
    Controller,
    /// The recovery key (Ed25519), kept offline.
    Recovery,
    /// The data key (X25519, HPKE). It never signs.
    Data,
    /// A Noise static key (X25519) of a host relay, a hub, an aggregator
    /// or a user. It never signs.
    Noise,
    /// The hub disk key: the root of the subkeys of the hub store. It
    /// never signs.
    Disk,
}

impl KeyKind {
    /// The contexts a key of this kind may sign.
    ///
    /// The join request is signed by "the new host or user key": the host
    /// key for a host, the request key for a user.
    pub fn contexts(self) -> &'static [Context] {
        use Context::*;
        match self {
            KeyKind::Host => &[Approval, Join, Ledger, Conflict, Baseline, State, Ack],
            KeyKind::Request => &[Join, Write, Beacon],
            KeyKind::Controller => &[Manifest, Remove, Alive, Write, Expected, Model, Genesis],
            KeyKind::Recovery => &[Manifest],
            KeyKind::Data | KeyKind::Noise | KeyKind::Disk => &[],
        }
    }

    pub fn may_sign(self, ctx: Context) -> bool {
        self.contexts().contains(&ctx)
    }

    /// The byte that names the kind in key files.
    pub(crate) fn code(self) -> u8 {
        match self {
            KeyKind::Host => 1,
            KeyKind::Request => 2,
            KeyKind::Controller => 3,
            KeyKind::Recovery => 4,
            KeyKind::Data => 5,
            KeyKind::Noise => 6,
            KeyKind::Disk => 7,
        }
    }
}

/// Why signing or checking failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    /// The key kind may not sign this context.
    WrongKeyType,
    /// The `ctx` of the map is not the expected one.
    WrongContext,
    /// The `fleet` of the map is not the expected fleet.
    WrongFleet,
    /// The signature does not match the bytes and the key.
    BadSignature,
    /// An event without `sig`.
    MissingSignature,
    /// Not deterministic CBOR, or no `ctx` and `fleet` keys.
    Cbor(CborError),
    /// A public key that is not a valid point, or one of small order.
    WeakKey,
    /// An event of another actor's stream than the key's.
    WrongActor,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignError::WrongKeyType => f.write_str("this key may not sign this context"),
            SignError::WrongContext => f.write_str("wrong context"),
            SignError::WrongFleet => f.write_str("wrong fleet"),
            SignError::BadSignature => f.write_str("bad signature"),
            SignError::MissingSignature => f.write_str("no signature"),
            SignError::Cbor(e) => write!(f, "signed structure: {e}"),
            SignError::WeakKey => f.write_str("invalid or weak public key"),
            SignError::WrongActor => {
                f.write_str("the event is not of the stream of the key's member")
            }
        }
    }
}

impl std::error::Error for SignError {}

impl From<CborError> for SignError {
    fn from(e: CborError) -> Self {
        SignError::Cbor(e)
    }
}

/// An Ed25519 secret key of one kind. It is zeroed on drop, and its
/// `Debug` shows only the kind and the public key.
pub struct SecretKey {
    kind: KeyKind,
    key: SigningKey,
}

impl SecretKey {
    /// The key of `kind` with the 32-byte seed `secret`. A kind that
    /// signs nothing (data, Noise, disk) is refused.
    pub fn new(kind: KeyKind, secret: &Secret) -> Result<SecretKey, SignError> {
        if kind.contexts().is_empty() {
            return Err(SignError::WrongKeyType);
        }
        Ok(SecretKey {
            kind,
            key: SigningKey::from_bytes(secret.expose()),
        })
    }

    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    pub fn public(&self) -> PublicKey {
        PublicKey {
            kind: self.kind,
            key: self.key.verifying_key(),
        }
    }

    fn sign_for(&self, ctx: Context, bytes: &[u8]) -> Result<[u8; 64], SignError> {
        if !self.kind.may_sign(ctx) {
            return Err(SignError::WrongKeyType);
        }
        Ok(self.key.sign(bytes).to_bytes())
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SecretKey({:?}, public {})",
            self.kind,
            self.public().hex()
        )
    }
}

/// An Ed25519 public key with the kind it was given for, for example by
/// the member entry in the manifest.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey {
    kind: KeyKind,
    key: VerifyingKey,
}

impl PublicKey {
    /// The key of `kind` from its 32 bytes. A kind that signs nothing is
    /// refused, and so is a point that is not valid or of small order: no
    /// signature checks against it with `verify_strict` anyway.
    pub fn from_bytes(kind: KeyKind, bytes: &[u8; 32]) -> Result<PublicKey, SignError> {
        if kind.contexts().is_empty() {
            return Err(SignError::WrongKeyType);
        }
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| SignError::WeakKey)?;
        if key.is_weak() {
            return Err(SignError::WeakKey);
        }
        Ok(PublicKey { kind, key })
    }

    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    pub(crate) fn hex(&self) -> String {
        cbor::hex(&self.to_bytes())
    }

    fn check(&self, bytes: &[u8], sig: &[u8]) -> Result<(), SignError> {
        let sig = Signature::from_slice(sig).map_err(|_| SignError::BadSignature)?;
        self.key
            .verify_strict(bytes, &sig)
            .map_err(|_| SignError::BadSignature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({:?}, {})", self.kind, self.hex())
    }
}

/// The two keys every signed structure has. Other keys are ignored here.
#[derive(Deserialize)]
struct Header {
    ctx: String,
    fleet: Hash,
}

/// Reads `ctx` and `fleet` of a signed structure. The fleet is zero for
/// the genesis and only for the genesis, so no other structure can pass
/// as a genesis and a genesis never passes as anything else.
fn header(raw: &[u8]) -> Result<(Context, Hash), SignError> {
    let h: Header = cbor::from_slice(raw)?;
    let ctx = Context::parse(&h.ctx).ok_or(SignError::WrongContext)?;
    if (ctx == Context::Genesis) != (h.fleet == Hash::ZERO) {
        return Err(SignError::WrongFleet);
    }
    Ok((ctx, h.fleet))
}

/// Checks `ctx` and `fleet` of a signed structure.
/// The context of a signed map, without checking its signature.
pub fn context_of(raw: &[u8]) -> Result<Context, SignError> {
    Ok(header(raw)?.0)
}

fn check_header(ctx: Context, fleet: &Hash, raw: &[u8]) -> Result<(), SignError> {
    let (got_ctx, got_fleet) = header(raw)?;
    if got_ctx != ctx {
        return Err(SignError::WrongContext);
    }
    if got_fleet != *fleet {
        return Err(SignError::WrongFleet);
    }
    Ok(())
}

/// A signed structure with its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedMap<T> {
    body: Signed<T>,
    sig: [u8; 64],
}

impl<T> SignedMap<T> {
    /// The map bytes that were signed.
    pub fn raw(&self) -> &[u8] {
        self.body.raw()
    }

    pub fn value(&self) -> &T {
        self.body.value()
    }

    pub fn sig(&self) -> &[u8; 64] {
        &self.sig
    }

    pub fn into_parts(self) -> (Signed<T>, [u8; 64]) {
        (self.body, self.sig)
    }
}

/// Encodes `value` once and signs the bytes. `value` must encode to a
/// map with `ctx` and `fleet`, and `key` must be allowed to sign that
/// context.
pub fn sign<T: Serialize>(key: &SecretKey, value: T) -> Result<SignedMap<T>, SignError> {
    let body = Signed::encode(value)?;
    let (ctx, _) = header(body.raw())?;
    let sig = key.sign_for(ctx, body.raw())?;
    Ok(SignedMap { body, sig })
}

/// Signs map bytes that are already encoded, for a second signature over
/// the same bytes (the controller key on a write). `raw` must be a map
/// with `ctx` and `fleet`, and `key` must be allowed to sign that context.
pub fn sign_bytes(key: &SecretKey, raw: &[u8]) -> Result<[u8; 64], SignError> {
    cbor::check(raw)?;
    let (ctx, _) = header(raw)?;
    key.sign_for(ctx, raw)
}

/// Checks a signed structure as received and decodes it.
///
/// Fails unless `key` may sign `ctx`, the map has exactly this `ctx` and
/// `fleet`, `sig` is a valid signature of `key` over `raw`, and `raw`
/// decodes to a `T` that encodes to the same bytes.
pub fn verify<T: Serialize + DeserializeOwned>(
    key: &PublicKey,
    ctx: Context,
    fleet: &Hash,
    raw: Vec<u8>,
    sig: &[u8],
) -> Result<Signed<T>, SignError> {
    if !key.kind.may_sign(ctx) {
        return Err(SignError::WrongKeyType);
    }
    check_header(ctx, fleet, &raw)?;
    key.check(&raw, sig)?;
    Ok(Signed::decode(raw)?)
}

/// The bytes the `sig` of an envelope covers: the envelope with `sig`
/// null. Envelope decoding already checks that the envelope encodes to
/// the bytes it was read from, so these bytes are the ones the writer
/// signed. The body is inside them as a byte string, unchanged.
fn unsigned_envelope(env: &EnvelopeV1) -> Result<Vec<u8>, SignError> {
    let mut unsigned = env.clone();
    unsigned.sig = None;
    Ok(cbor::to_vec(&unsigned)?)
}

/// Signs an event for a signed stream. The body must be a signed
/// structure whose `ctx` `key` may sign. Any `sig` in `env` is replaced.
pub fn sign_event(key: &SecretKey, mut env: EnvelopeV1) -> Result<Event, SignError> {
    let (ctx, _) = header(&env.body.0)?;
    let sig = key.sign_for(ctx, &unsigned_envelope(&env)?)?;
    env.sig = Some(Bytes(sig.to_vec()));
    Ok(Event::encode(env)?)
}

/// [`verify_event`] for a stream of one actor (`ledger/<host>`,
/// `alive/<controller>`, `telemetry/<host>`, `audit/<member>`): the
/// event must also be of that actor's stream. `key` must be the key of
/// `actor` in the manifest; [`verify_event`] alone does not tie the key
/// to the actor of the stream, so every reader of such a stream calls
/// this one. Error [`SignError::WrongActor`] for an event of another
/// stream or of a stream without an actor.
pub fn verify_actor_event(
    key: &PublicKey,
    ctx: Context,
    fleet: &Hash,
    actor: &sockowl_proto::event::ActorId,
    event: &Event,
) -> Result<(), SignError> {
    use sockowl_proto::StreamId;
    let owner = match &event.envelope().stream {
        StreamId::Ledger(a) | StreamId::Alive(a) | StreamId::Telemetry(a) | StreamId::Audit(a) => a,
        StreamId::Manifest | StreamId::Findings => return Err(SignError::WrongActor),
    };
    if owner != actor {
        return Err(SignError::WrongActor);
    }
    verify_event(key, ctx, fleet, event)
}

/// Checks the `sig` of an event: the body must be a signed structure with
/// this `ctx` and `fleet`, `key` must be allowed to sign `ctx`, and `sig`
/// must be its signature over the envelope with `sig` null.
pub fn verify_event(
    key: &PublicKey,
    ctx: Context,
    fleet: &Hash,
    event: &Event,
) -> Result<(), SignError> {
    let env = event.envelope();
    let sig = env.sig.as_ref().ok_or(SignError::MissingSignature)?;
    if !key.kind.may_sign(ctx) {
        return Err(SignError::WrongKeyType);
    }
    check_header(ctx, fleet, &env.body.0)?;
    key.check(&unsigned_envelope(env)?, &sig.0)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use sockowl_proto::StreamId;
    use std::io::Write;
    use std::path::PathBuf;

    /// A sample structure; real ones come with their steps.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        ctx: Context,
        fleet: Hash,
        id: u64,
        note: String,
    }

    fn fleet() -> Hash {
        Hash::of(b"sockowl test fleet")
    }

    /// Fixed test keys from fixed seeds.
    fn key(kind: KeyKind) -> SecretKey {
        let seed = match kind {
            KeyKind::Host => 0x11,
            KeyKind::Request => 0x22,
            KeyKind::Controller => 0x33,
            KeyKind::Recovery => 0x44,
            KeyKind::Data => 0x55,
            KeyKind::Noise => 0x66,
            KeyKind::Disk => 0x77,
        };
        SecretKey::new(kind, &Secret::from_bytes([seed; 32])).unwrap()
    }

    const SIGNERS: [KeyKind; 4] = [
        KeyKind::Host,
        KeyKind::Request,
        KeyKind::Controller,
        KeyKind::Recovery,
    ];

    /// The first kind that may sign `ctx`.
    fn signer(ctx: Context) -> SecretKey {
        key(SIGNERS.into_iter().find(|k| k.may_sign(ctx)).unwrap())
    }

    /// The fleet of a context: zero for the genesis only.
    fn fleet_of(ctx: Context) -> Hash {
        if ctx == Context::Genesis {
            Hash::ZERO
        } else {
            fleet()
        }
    }

    fn sample(ctx: Context) -> Sample {
        Sample {
            ctx,
            fleet: fleet_of(ctx),
            id: u64::MAX,
            note: "/usr/bin/curl".into(),
        }
    }

    /// Compares `now` with a known-answer file under `testdata/`, like
    /// `fixed_file` in `sockowl-proto`: `UPDATE_GOLDEN=1` (without `CI`)
    /// creates a missing file, and never replaces one.
    pub(crate) fn fixed_file(rel: &str, now: &[u8]) {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join(rel);
        let may_write = std::env::var_os("UPDATE_GOLDEN").is_some_and(|v| v == "1")
            && std::env::var_os("CI").is_none();
        if may_write {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&p)
            {
                f.write_all(now).unwrap();
            }
        }
        let file = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        assert!(
            file == now,
            "{}: the known answer changed, never edit this file",
            p.display()
        );
    }

    /// Three lines of hex: the map bytes, the signature, the public key.
    fn golden_text(raw: &[u8], sig: &[u8], public: &PublicKey) -> Vec<u8> {
        format!("{}\n{}\n{}\n", cbor::hex(raw), cbor::hex(sig), public.hex()).into_bytes()
    }

    #[test]
    fn context_strings_are_the_design_table() {
        let all: Vec<&str> = Context::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            all,
            [
                "sockowl/manifest/v1",
                "sockowl/remove/v1",
                "sockowl/alive/v1",
                "sockowl/approval/v1",
                "sockowl/join/v1",
                "sockowl/ledger/v1",
                "sockowl/conflict/v1",
                "sockowl/baseline/v1",
                "sockowl/state/v1",
                "sockowl/write/v1",
                "sockowl/beacon/v1",
                "sockowl/ack/v1",
                "sockowl/expected/v1",
                "sockowl/model/v1",
                "sockowl/genesis/v1",
            ]
        );
        for c in Context::ALL {
            assert_eq!(Context::parse(c.as_str()), Some(c));
            assert!(SIGNERS.iter().any(|k| k.may_sign(c)), "{c:?} has no signer");
        }
        assert_eq!(Context::parse("sockowl/manifest/v2"), None);
        for k in [KeyKind::Data, KeyKind::Noise, KeyKind::Disk] {
            assert!(k.contexts().is_empty());
            assert_eq!(
                SecretKey::new(k, &Secret::from_bytes([1; 32])).unwrap_err(),
                SignError::WrongKeyType
            );
        }
    }

    #[test]
    fn weak_public_keys_are_refused() {
        // The identity point and a point of order 8 (both small order).
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut order8 = [0u8; 32];
        order8[31] = 0x80;
        for weak in [identity, order8] {
            assert_eq!(
                PublicKey::from_bytes(KeyKind::Host, &weak).unwrap_err(),
                SignError::WeakKey
            );
        }
        let good = key(KeyKind::Host).public().to_bytes();
        PublicKey::from_bytes(KeyKind::Host, &good).unwrap();
    }

    #[test]
    fn golden_file_per_context() {
        for ctx in Context::ALL {
            let key = signer(ctx);
            let signed = sign(&key, sample(ctx)).unwrap();
            let text = golden_text(signed.raw(), signed.sig(), &key.public());
            fixed_file(&format!("{}.signed.hex", ctx.as_str()), &text);
            let back: Signed<Sample> = verify(
                &key.public(),
                ctx,
                &fleet_of(ctx),
                signed.raw().to_vec(),
                signed.sig(),
            )
            .unwrap();
            assert_eq!(back.value(), &sample(ctx));
        }
    }

    #[test]
    fn zero_fleet_is_for_the_genesis_only() {
        let key = key(KeyKind::Controller);
        // A manifest change with a zero fleet is never signed or accepted.
        let mut change = sample(Context::Manifest);
        change.fleet = Hash::ZERO;
        assert_eq!(
            sign(&key, change.clone()).unwrap_err(),
            SignError::WrongFleet
        );
        let s = sign(&key, sample(Context::Genesis)).unwrap();
        let raw = cbor::to_vec(&change).unwrap();
        assert_eq!(
            verify::<Sample>(&key.public(), Context::Manifest, &Hash::ZERO, raw, s.sig())
                .unwrap_err(),
            SignError::WrongFleet
        );
        // A genesis with a fleet is refused as well.
        let mut g = sample(Context::Genesis);
        g.fleet = fleet();
        assert_eq!(sign(&key, g).unwrap_err(), SignError::WrongFleet);
        // Only a controller signs a genesis; the recovery key does not.
        assert!(!KeyKind::Recovery.may_sign(Context::Genesis));
        verify::<Sample>(
            &key.public(),
            Context::Genesis,
            &Hash::ZERO,
            s.raw().to_vec(),
            s.sig(),
        )
        .unwrap();
    }

    #[test]
    fn wrong_context_fails() {
        let key = key(KeyKind::Host);
        let s = sign(&key, sample(Context::Ledger)).unwrap();
        let got = verify::<Sample>(
            &key.public(),
            Context::State,
            &fleet(),
            s.raw().to_vec(),
            s.sig(),
        );
        assert_eq!(got.unwrap_err(), SignError::WrongContext);
    }

    #[test]
    fn wrong_fleet_fails() {
        let key = key(KeyKind::Host);
        let s = sign(&key, sample(Context::Ledger)).unwrap();
        let other = Hash::of(b"another fleet");
        let got = verify::<Sample>(
            &key.public(),
            Context::Ledger,
            &other,
            s.raw().to_vec(),
            s.sig(),
        );
        assert_eq!(got.unwrap_err(), SignError::WrongFleet);
    }

    #[test]
    fn wrong_key_type_fails() {
        // A host key cannot sign a manifest change ...
        let host = key(KeyKind::Host);
        assert_eq!(
            sign(&host, sample(Context::Manifest)).unwrap_err(),
            SignError::WrongKeyType
        );
        // ... and a manifest change signed by the same secret bytes is not
        // accepted from a key given as a host key.
        let seed = Secret::from_bytes([0x11; 32]);
        let as_controller = SecretKey::new(KeyKind::Controller, &seed).unwrap();
        let s = sign(&as_controller, sample(Context::Manifest)).unwrap();
        let got = verify::<Sample>(
            &host.public(),
            Context::Manifest,
            &fleet(),
            s.raw().to_vec(),
            s.sig(),
        );
        assert_eq!(got.unwrap_err(), SignError::WrongKeyType);
        // The data key never signs.
        assert_eq!(
            SecretKey::new(KeyKind::Data, &seed).unwrap_err(),
            SignError::WrongKeyType
        );
    }

    #[test]
    fn wrong_key_fails() {
        let s = sign(&key(KeyKind::Controller), sample(Context::Alive)).unwrap();
        let other = SecretKey::new(KeyKind::Controller, &Secret::from_bytes([9; 32])).unwrap();
        let got = verify::<Sample>(
            &other.public(),
            Context::Alive,
            &fleet(),
            s.raw().to_vec(),
            s.sig(),
        );
        assert_eq!(got.unwrap_err(), SignError::BadSignature);
    }

    #[test]
    fn changed_bytes_fail() {
        let key = key(KeyKind::Request);
        let s = sign(&key, sample(Context::Write)).unwrap();
        let check = |raw: Vec<u8>, sig: &[u8]| {
            verify::<Sample>(&key.public(), Context::Write, &fleet(), raw, sig)
        };
        // Another value, still canonical and with the same ctx and fleet.
        let mut changed = sample(Context::Write);
        changed.id = 7;
        let raw = cbor::to_vec(&changed).unwrap();
        assert_eq!(check(raw, s.sig()).unwrap_err(), SignError::BadSignature);
        // One byte of the note flipped (`fleet` is the last key).
        let mut raw = s.raw().to_vec();
        let at = raw.windows(4).position(|w| w == b"curl").unwrap();
        raw[at] ^= 1;
        assert_eq!(check(raw, s.sig()).unwrap_err(), SignError::BadSignature);
        // A changed signature.
        let mut sig = *s.sig();
        sig[0] ^= 1;
        assert_eq!(
            check(s.raw().to_vec(), &sig).unwrap_err(),
            SignError::BadSignature
        );
        assert_eq!(
            check(s.raw().to_vec(), &sig[..63]).unwrap_err(),
            SignError::BadSignature
        );
        check(s.raw().to_vec(), s.sig()).unwrap();
    }

    #[test]
    fn a_map_without_ctx_or_fleet_is_not_signed() {
        #[derive(Serialize)]
        struct NoCtx {
            fleet: Hash,
        }
        #[derive(Serialize)]
        struct NoFleet {
            ctx: Context,
        }
        let key = key(KeyKind::Host);
        assert!(matches!(
            sign(&key, NoCtx { fleet: fleet() }),
            Err(SignError::Cbor(_))
        ));
        assert!(matches!(
            sign(
                &key,
                NoFleet {
                    ctx: Context::Ledger
                }
            ),
            Err(SignError::Cbor(_))
        ));
    }

    #[test]
    fn non_canonical_bytes_fail() {
        let key = key(KeyKind::Host);
        let s = sign(&key, sample(Context::Ack)).unwrap();
        // A map with a key the type does not know: canonical, signed, but
        // not a `Sample`.
        #[derive(Serialize)]
        struct Extra {
            ctx: Context,
            fleet: Hash,
            id: u64,
            note: String,
            zzz: u8,
        }
        let extra = sign(
            &key,
            Extra {
                ctx: Context::Ack,
                fleet: fleet(),
                id: 1,
                note: String::new(),
                zzz: 0,
            },
        )
        .unwrap();
        let got = verify::<Sample>(
            &key.public(),
            Context::Ack,
            &fleet(),
            extra.raw().to_vec(),
            extra.sig(),
        );
        assert!(matches!(got, Err(SignError::Cbor(_))));
        // Bytes with a trailing byte are refused before any signature check.
        let mut raw = s.raw().to_vec();
        raw.push(0);
        let got = verify::<Sample>(&key.public(), Context::Ack, &fleet(), raw, s.sig());
        assert_eq!(got.unwrap_err(), SignError::Cbor(CborError::TrailingBytes));
    }

    fn envelope(ctx: Context) -> EnvelopeV1 {
        let body = cbor::to_vec(&sample(ctx)).unwrap();
        EnvelopeV1 {
            kind: "sockowl/ledger/rule-added".into(),
            version: 1,
            stream: StreamId::Ledger(sockowl_proto::event::ActorId::new("web1").unwrap()),
            seq: 1,
            prev: Hash::ZERO,
            causation: None,
            issued_at: 1_700_000_000_000,
            body: Bytes(body),
            sig: None,
        }
    }

    #[test]
    fn event_signature_round_trips_and_is_golden() {
        let key = key(KeyKind::Host);
        let ev = sign_event(&key, envelope(Context::Ledger)).unwrap();
        verify_event(&key.public(), Context::Ledger, &fleet(), &ev).unwrap();
        let sig = &ev.envelope().sig.as_ref().unwrap().0;
        fixed_file(
            "sockowl/event/envelope/v1.signed.hex",
            &golden_text(ev.raw(), sig, &key.public()),
        );
        // Read back from its bytes, as a reader gets it.
        let read = Event::decode(ev.raw().to_vec()).unwrap();
        verify_event(&key.public(), Context::Ledger, &fleet(), &read).unwrap();
    }

    #[test]
    fn bad_event_signatures_fail() {
        let host = key(KeyKind::Host);
        let ev = sign_event(&host, envelope(Context::Ledger)).unwrap();
        let p = host.public();
        assert_eq!(
            verify_event(&p, Context::State, &fleet(), &ev).unwrap_err(),
            SignError::WrongContext
        );
        assert_eq!(
            verify_event(&p, Context::Ledger, &Hash::of(b"x"), &ev).unwrap_err(),
            SignError::WrongFleet
        );
        let as_request = PublicKey::from_bytes(KeyKind::Request, &p.to_bytes()).unwrap();
        assert_eq!(
            verify_event(&as_request, Context::Ledger, &fleet(), &ev).unwrap_err(),
            SignError::WrongKeyType
        );
        // Another seq under the same signature.
        let mut env = ev.envelope().clone();
        env.seq = 2;
        env.prev = Hash::of(b"prev");
        let moved = Event::encode(env).unwrap();
        assert_eq!(
            verify_event(&p, Context::Ledger, &fleet(), &moved).unwrap_err(),
            SignError::BadSignature
        );
        let unsigned = Event::encode(envelope(Context::Ledger)).unwrap();
        assert_eq!(
            verify_event(&p, Context::Ledger, &fleet(), &unsigned).unwrap_err(),
            SignError::MissingSignature
        );
        // A host key cannot sign an event whose body is a manifest change.
        assert_eq!(
            sign_event(&host, envelope(Context::Manifest)).unwrap_err(),
            SignError::WrongKeyType
        );
    }

    #[test]
    fn debug_does_not_show_the_secret() {
        let bytes = [0xab; 32];
        let k = SecretKey::new(KeyKind::Controller, &Secret::from_bytes(bytes)).unwrap();
        let shown = format!("{k:?} {:?}", Secret::from_bytes(bytes));
        assert!(!shown.contains(&cbor::hex(&bytes)), "{shown}");
        assert!(!shown.contains("171, 171"), "{shown}");
        assert!(shown.contains(&k.public().hex()), "{shown}");
    }
}
