//! Events, streams and hashes.
//!
//! A stream is an ordered list of events with exactly one writer. Each
//! event is an [`EnvelopeV1`] in deterministic CBOR ([`crate::cbor`]). An
//! [`Event`] is an envelope read from bytes: it keeps those bytes, and its
//! [`Event::hash`] is the BLAKE3 hash of them. The `prev` of the next
//! event in the stream is that hash.

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

use crate::cbor::{self, Bytes, CborError, Signed};
use crate::version::Versioned;

/// A BLAKE3 hash (32 bytes). Every hash in the fleet is one: event
/// `prev`, rule-set hashes, content hashes, the fleet fingerprint, the
/// manifest chain and the join code. In CBOR it is a byte string; in
/// human-readable formats such as the JSON of the local socket it is 64
/// lowercase hex digits.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    /// The `prev` of the first event in a stream: there is no event
    /// before it.
    pub const ZERO: Hash = Hash([0; 32]);

    /// The hash of `bytes`.
    pub fn of(bytes: &[u8]) -> Hash {
        Hash(*blake3::hash(bytes).as_bytes())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&cbor::hex(&self.0))
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({self})")
    }
}

impl FromStr for Hash {
    type Err = String;
    fn from_str(s: &str) -> Result<Hash, String> {
        let b = cbor::unhex(s).ok_or("hash: not hex")?;
        Ok(Hash(b.try_into().map_err(|_| "hash: not 32 bytes")?))
    }
}

impl Serialize for Hash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            return s.serialize_str(&self.to_string());
        }
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Hash {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Hash;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("32 bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Hash, E> {
                Ok(Hash(
                    v.try_into()
                        .map_err(|_| E::invalid_length(v.len(), &self))?,
                ))
            }
        }
        if d.is_human_readable() {
            // Lowercase only: one hash has one text.
            let text = String::deserialize(d)?;
            if text.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(de::Error::custom("hash: not lowercase hex"));
            }
            return text.parse().map_err(de::Error::custom);
        }
        d.deserialize_bytes(V)
    }
}

/// Longest [`ActorId`], in bytes.
pub const MAX_ACTOR_ID: usize = 64;

/// The id of a host, controller or member in a stream id.
///
/// For now a bounded name: 1 to [`MAX_ACTOR_ID`] bytes of ASCII letters,
/// digits, `.`, `_` and `-`, not starting with `.` (so never `.` or
/// `..`). Step S05 defines the real key ids; they must
/// fit these rules or replace this type.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct ActorId(String);

impl ActorId {
    pub fn new(s: &str) -> Result<ActorId, String> {
        let ok = !s.is_empty()
            && !s.starts_with('.')
            && s.len() <= MAX_ACTOR_ID
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if ok {
            Ok(ActorId(s.to_owned()))
        } else {
            Err(format!("bad id {s:?}"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// As text; the decoder checks the rules of [`ActorId::new`].
impl Serialize for ActorId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ActorId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        ActorId::new(&s).map_err(de::Error::custom)
    }
}

/// A stream. In CBOR it is its name as text, for example `ledger/web1`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum StreamId {
    /// The manifest chain, written by the controllers.
    Manifest,
    /// The rule changes of a host, written by its `sockowld`.
    Ledger(ActorId),
    /// The liveness attestations of a controller.
    Alive(ActorId),
    /// Snapshots, deltas and log lines of a host, written by its relay.
    Telemetry(ActorId),
    /// Findings of the hub.
    Findings,
    /// Connections and write requests of a member.
    Audit(ActorId),
}

impl StreamId {
    /// True for the streams that are kept forever (`manifest`, `ledger`,
    /// `alive`). The others are kept for the retention time only.
    ///
    /// A reader stops a forever stream at an event of an unknown version
    /// and keeps the event; in the other streams it drops and counts it.
    pub fn is_forever(&self) -> bool {
        matches!(
            self,
            StreamId::Manifest | StreamId::Ledger(_) | StreamId::Alive(_)
        )
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StreamId::Manifest => f.write_str("manifest"),
            StreamId::Findings => f.write_str("findings"),
            StreamId::Ledger(id) => write!(f, "ledger/{}", id.0),
            StreamId::Alive(id) => write!(f, "alive/{}", id.0),
            StreamId::Telemetry(id) => write!(f, "telemetry/{}", id.0),
            StreamId::Audit(id) => write!(f, "audit/{}", id.0),
        }
    }
}

impl FromStr for StreamId {
    type Err = String;
    fn from_str(s: &str) -> Result<StreamId, String> {
        Ok(match s.split_once('/') {
            None if s == "manifest" => StreamId::Manifest,
            None if s == "findings" => StreamId::Findings,
            Some(("ledger", id)) => StreamId::Ledger(ActorId::new(id)?),
            Some(("alive", id)) => StreamId::Alive(ActorId::new(id)?),
            Some(("telemetry", id)) => StreamId::Telemetry(ActorId::new(id)?),
            Some(("audit", id)) => StreamId::Audit(ActorId::new(id)?),
            _ => return Err(format!("unknown stream {s:?}")),
        })
    }
}

impl Serialize for StreamId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for StreamId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(de::Error::custom)
    }
}

/// The envelope of every event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeV1 {
    /// The event type, for example `sockowl/ledger/rule-added`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The version of that type; it only grows.
    pub version: u16,
    pub stream: StreamId,
    /// Position in the stream: starts at 1, no gaps.
    pub seq: u64,
    /// [`Event::hash`] of the previous event in the stream;
    /// [`Hash::ZERO`] for `seq` 1.
    pub prev: Hash,
    /// The hash of the command or event that caused this event, if any.
    pub causation: Option<Hash>,
    /// The writer's time in milliseconds since the Unix epoch. Information
    /// only: the order comes from `seq`.
    pub issued_at: u64,
    /// The body, in deterministic CBOR. It is checked with the envelope,
    /// and decoded only by a reader that knows `kind` in `version`.
    pub body: Bytes,
    /// The writer's signature, in signed streams: Ed25519 over the
    /// envelope encoded with `sig` null (see `sockowl-fleet`).
    pub sig: Option<Bytes>,
}

impl Versioned for EnvelopeV1 {
    const TYPE: &'static str = "sockowl/event/envelope";
    const VERSION: u16 = 1;
}
crate::versions!(EnvelopeV1);

/// An envelope with the bytes it was read from or written to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    signed: Signed<EnvelopeV1>,
    hash: Hash,
}

impl Event {
    /// Checks and decodes one encoded envelope.
    pub fn decode(raw: Vec<u8>) -> Result<Event, CborError> {
        let signed: Signed<EnvelopeV1> = Signed::decode(raw)?;
        Self::new(signed)
    }

    /// Encodes `envelope` once, for the writer of the stream.
    pub fn encode(envelope: EnvelopeV1) -> Result<Event, CborError> {
        Self::new(Signed::encode(envelope)?)
    }

    fn new(signed: Signed<EnvelopeV1>) -> Result<Event, CborError> {
        let e = signed.value();
        if e.seq == 0 {
            return Err(CborError::Decode("seq starts at 1".into()));
        }
        if e.seq == 1 && e.prev != Hash::ZERO {
            return Err(CborError::Decode("seq 1 needs a zero prev".into()));
        }
        cbor::check(&e.body.0)?;
        let hash = Hash::of(signed.raw());
        Ok(Event { signed, hash })
    }

    pub fn envelope(&self) -> &EnvelopeV1 {
        self.signed.value()
    }

    pub fn raw(&self) -> &[u8] {
        self.signed.raw()
    }

    /// BLAKE3 of [`Event::raw`]: the `prev` of the next event.
    pub fn hash(&self) -> Hash {
        self.hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::{Cbor, decodes, encodes, every_version_has_a_file, fixed_file};

    fn id(s: &str) -> ActorId {
        ActorId::new(s).unwrap()
    }

    /// One envelope per stream kind, in the order of the golden file.
    /// They set every field and use the largest values.
    fn envelopes() -> Vec<EnvelopeV1> {
        let streams = [
            StreamId::Manifest,
            StreamId::Ledger(id("web1")),
            StreamId::Alive(id("ctl-a")),
            StreamId::Telemetry(id("db.2")),
            StreamId::Findings,
            StreamId::Audit(id("alice_1")),
        ];
        streams
            .into_iter()
            .enumerate()
            .map(|(i, stream)| EnvelopeV1 {
                kind: "sockowl/test/thing".into(),
                version: u16::MAX - i as u16,
                stream,
                seq: u64::MAX - i as u64,
                prev: Hash([0xa0 + i as u8; 32]),
                causation: Some(Hash([i as u8; 32])),
                issued_at: u64::MAX,
                body: Bytes(cbor::to_vec(&(i as u64, "body")).unwrap()),
                sig: Some(Bytes(vec![0x5a; 64])),
            })
            .collect()
    }

    #[test]
    fn every_envelope_version_has_a_file() {
        every_version_has_a_file::<Cbor>(EnvelopeV1::TYPE, EnvelopeV1::VERSION).unwrap();
    }

    #[test]
    fn envelope_files_decode() {
        decodes::<Cbor, EnvelopeV1, _>(&envelopes()).unwrap();
    }

    #[test]
    fn envelope_encodes_to_its_file() {
        encodes::<Cbor, _>(&envelopes()).unwrap();
    }

    #[test]
    fn blake3_known_answers() {
        // From the BLAKE3 test vectors: the hash of no input.
        assert_eq!(
            Hash::of(b"").to_string(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        // The hash of each golden envelope, one per line.
        let mut lines = String::new();
        for e in envelopes() {
            lines += &format!("{}\n", Hash::of(&cbor::to_vec(&e).unwrap()));
        }
        fixed_file(EnvelopeV1::TYPE, "v1.blake3", lines.as_bytes()).unwrap();
    }

    #[test]
    fn hash_parses_and_shows_as_hex() {
        let h = Hash::of(b"abc");
        assert_eq!(h.to_string().parse::<Hash>(), Ok(h));
        assert!("00".parse::<Hash>().is_err());
    }

    #[test]
    fn stream_ids_round_trip() {
        for e in envelopes() {
            let s = e.stream.to_string();
            assert_eq!(s.parse::<StreamId>(), Ok(e.stream));
        }
        for bad in [
            "",
            "ledger",
            "ledger/",
            "ledger/a/b",
            "nope/x",
            "manifest/x",
            "audit/ä",
        ] {
            assert!(bad.parse::<StreamId>().is_err(), "{bad}");
        }
        assert!(ActorId::new(&"a".repeat(MAX_ACTOR_ID)).is_ok());
        assert!(ActorId::new(&"a".repeat(MAX_ACTOR_ID + 1)).is_err());
        for bad in [".", "..", ".hidden"] {
            assert!(ActorId::new(bad).is_err(), "{bad}");
        }
        assert!(ActorId::new("web.1").is_ok());
    }

    #[test]
    fn forever_and_retention_streams() {
        let forever: Vec<bool> = envelopes().iter().map(|e| e.stream.is_forever()).collect();
        assert_eq!(forever, [true, true, true, false, false, false]);
    }

    #[test]
    fn event_keeps_bytes_and_hashes_them() {
        let e = envelopes().remove(0);
        let ev = Event::encode(e.clone()).unwrap();
        assert_eq!(ev.envelope(), &e);
        assert_eq!(ev.hash(), Hash::of(ev.raw()));
        let again = Event::decode(ev.raw().to_vec()).unwrap();
        assert_eq!(again, ev);
    }

    #[test]
    fn bad_envelopes_are_refused() {
        let mut e = envelopes().remove(0);
        e.seq = 0;
        assert!(Event::encode(e.clone()).is_err());
        e.seq = 1;
        assert!(Event::encode(e.clone()).is_err(), "seq 1 needs a zero prev");
        e.prev = Hash::ZERO;
        Event::encode(e.clone()).unwrap();
        e.body = Bytes(vec![0x18, 0x01]); // a long integer form
        assert!(Event::encode(e.clone()).is_err());

        // An unknown field.
        #[derive(Serialize)]
        struct More {
            #[serde(flatten)]
            e: EnvelopeV1,
            extra: u8,
        }
        let mut e = envelopes().remove(0);
        e.seq = 2;
        let raw = cbor::to_vec(&More {
            e: e.clone(),
            extra: 1,
        })
        .unwrap();
        assert!(Event::decode(raw).is_err());

        // A missing key of an `Option` field: it would decode as None and
        // give a second encoding, with another hash, of the same value.
        e.sig = None;
        let ok = cbor::to_vec(&e).unwrap();
        Event::decode(ok.clone()).unwrap();
        let ciborium::Value::Map(entries) = ciborium::Value::serialized(&e).unwrap() else {
            unreachable!()
        };
        let without: Vec<_> = entries
            .into_iter()
            .filter(|(k, _)| k.as_text() != Some("sig"))
            .collect();
        let raw = cbor::to_vec(&ciborium::Value::Map(without)).unwrap();
        assert_ne!(raw, ok);
        assert_eq!(
            Event::decode(raw).unwrap_err(),
            CborError::NotCanonicalValue
        );
    }
}
