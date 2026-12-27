//! Snapshots and deltas on the network.
//!
//! The relay reads full snapshots from `sockowld` and sends the hub only
//! what changed since the last update it sent ([`Encoder`]). The hub and
//! the fleet UI apply the updates with the same code ([`Decoder`]). An
//! update ([`UpdateV1`]) is either full or a delta against the update
//! before it.
//!
//! # Strings and numbers
//!
//! An attacker can put chosen strings into a snapshot (DNS names, SNI)
//! next to secret strings (command lines, paths). If both were compressed
//! together, the compressed size would leak the secrets. So strings are
//! never compressed: each distinct string goes once into a string table
//! of the session ([`UpdateV1::strings`], only the additions), and the
//! rest of the update, the number part, refers to it by its index. Only
//! the number part is compressed with zstd. It holds numbers, the shape
//! of the snapshot and string indexes, but no string bytes.
//!
//! Residual leaks, accepted (padding and the steady rate of the transport
//! hide most of them):
//!
//! - A chosen string that is equal to a string already in the table adds
//!   nothing to the table, so the size shows that the guess was right in
//!   full. It does not show a partly right guess.
//! - The number part is not free of secrets: it holds the addresses,
//!   ports and counters of all flows, and an attacker can add flows with
//!   chosen addresses and ports (by connecting to the host). The
//!   compressed size can show if a chosen address or port is equal to
//!   that of another flow, a small oracle of the same kind as CRIME.
//!
//! # The number part, format v1
//!
//! The snapshot is first turned into a CBOR value tree (as `ciborium`
//! does it with serde). The number part is a sequence of tokens. Each
//! token starts with one tag byte; a `varint` is an unsigned LEB128
//! number in its shortest form (at most 10 bytes).
//!
//! | Tag | Token | Then |
//! |---|---|---|
//! | `0x00` | null | |
//! | `0x01` | false | |
//! | `0x02` | true | |
//! | `0x03` | integer `n` | varint `n` |
//! | `0x04` | integer `-1 - n` | varint `n` |
//! | `0x05` | float | 8 bytes, the IEEE 754 bits big endian |
//! | `0x06` | text | varint index into the string table (must be UTF-8) |
//! | `0x07` | bytes | varint index into the string table |
//! | `0x08` | list | varint count, then that many values |
//! | `0x09` | map | varint count, then that many key and value pairs |
//! | `0x10` | keep | (op) the value of the base, unchanged |
//! | `0x11` | list patch | (op) varint count, then that many items |
//! | `0x12` | map patch | (op) varint count, then that many entries |
//! | `0x13` | at | varint index `i` into the base list or map, then an op |
//!
//! A full update is one value. A delta is one op against the last tree:
//! an op is `keep`, a patch or a new value. An item of a list patch is
//! `at i` (an op against item `i` of the base list) or a new value. An
//! entry of a map patch is `at i` (key `i` of the base map, and an op
//! against its value) or a new key and a new value. The ops say nothing
//! about entries of the base that are not named: they are gone. One patch
//! names each `i` at most once, and no map (patched or new) has a key
//! twice. A float must be finite; the sender writes a NaN or an infinity
//! as 0.
//!
//! The sender cuts a text or byte string over [`MAX_STRING`] bytes to
//! `MAX_STRING - 33` bytes (text back to a char boundary) and adds `~`
//! and 32 hex digits of the BLAKE3 hash of the full string. The hash
//! keeps two long map keys with the same start apart, so a snapshot the
//! sender can send never fails on the receiver with a repeated key.
//!
//! # Limits
//!
//! The decoder refuses every break of the format and of the limits in
//! [`crate::limits`]: a number part over [`MAX_UPDATE`] bytes before or
//! after compression, more than [`MAX_STRINGS`] or [`MAX_STRING_BYTES`] in
//! the table, a string over [`MAX_STRING`] bytes, nesting over
//! [`MAX_DEPTH`], a list or map over [`MAX_LIST`] items, and a tree with
//! more than [`MAX_TREE_NODES`] nodes or [`MAX_TREE_BYTES`] string bytes
//! (copies of unchanged parts count too). The tree must then decode as
//! the snapshot type. An update is applied in full or not at all.
//!
//! # When a full snapshot goes out
//!
//! After a connect (the first update of an encoder), after
//! [`Encoder::force_full`] (the receiver saw a gap and asked, or the
//! sender dropped an update because the queue was full), and when the
//! string table is full. A full update starts a new string table. A full
//! snapshot of 4 MiB takes about 4 s at the default rate of the
//! transport; the deltas after it queue behind it and stay correct,
//! because each one is against the update before it, not against what
//! arrived.
//!
//! # Times
//!
//! Hosts send ages, not times: [`to_ages`] before encoding, and the
//! receiver stamps its own time with [`from_ages`].

use ciborium::Value;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use crate::cbor::Bytes;
use crate::limits::{
    MAX_DEPTH, MAX_LIST, MAX_STRING, MAX_STRING_BYTES, MAX_STRINGS, MAX_TREE_BYTES, MAX_TREE_NODES,
    MAX_UPDATE,
};
use crate::local::{Collector, SnapshotV4};

/// The snapshot type that updates carry.
pub type Snapshot = SnapshotV4;

/// One update of a host's snapshot: full, or a delta against the update
/// before it. Part of `sockowl/net/host-to-hub` v1 and
/// `sockowl/net/hub-to-ui` v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateV1 {
    /// Counts the updates of one encoder: 1 for the first, then plus 1. A
    /// delta must be exactly one more than the update before it.
    pub seq: u64,
    /// A full snapshot: the receiver starts a new tree and a new string
    /// table.
    pub full: bool,
    /// Age of the snapshot in milliseconds when it was sent.
    pub age_ms: u64,
    /// The strings to add to the string table, in index order.
    pub strings: Vec<Bytes>,
    /// Length of the number part before compression.
    pub numbers_len: u32,
    /// The number part (see the module documentation), compressed with
    /// zstd.
    pub numbers: Bytes,
}

/// Bytes of a transport update around the strings and the number part of
/// an [`UpdateV1`]: the envelope length, the envelope and message CBOR, a
/// host id of `HubToUi`, the other fields. Generous; a test checks it.
const UPDATE_OVERHEAD: usize = 512;

/// CBOR head of one table string (at most [`MAX_STRING`] bytes).
const STRING_HEAD: usize = 3;

impl UpdateV1 {
    /// An upper bound of the bytes of this update in a transport update,
    /// as `HostToHub::Update` or `HubToUi::Host`, with its envelope.
    pub fn wire_len_bound(&self) -> usize {
        self.strings
            .iter()
            .fold(UPDATE_OVERHEAD + 5 + self.numbers.0.len(), |acc, s| {
                acc.saturating_add(STRING_HEAD + s.0.len())
            })
    }
}

/// Why an update cannot be made or applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaError {
    /// A delta that does not follow the last update. Not a protocol
    /// error: the receiver asks for a full snapshot.
    Gap,
    /// A delta while the receiver has no tree (after a gap). Not a
    /// protocol error: drop it and wait for the full snapshot.
    NeedFull,
    /// The same `at i` twice in one patch, or a map with a key twice.
    Repeated,
    /// A float that is NaN or infinite.
    BadFloat,
    /// An update with `seq` 0.
    BadSeq,
    /// The number part, before or after compression, is over its limit.
    TooLarge,
    /// The string table would go over [`MAX_STRINGS`] or
    /// [`MAX_STRING_BYTES`].
    TableFull,
    /// A string in the table over [`MAX_STRING`] bytes.
    StringTooLong,
    /// The tree goes over [`MAX_TREE_NODES`] or [`MAX_TREE_BYTES`].
    TreeTooLarge,
    /// Nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// A list or map with more than [`MAX_LIST`] items.
    TooMany,
    /// The number part ends inside a token.
    Truncated,
    /// Bytes after the last token.
    TrailingBytes,
    /// An unknown tag, or an op where only a value may be.
    BadTag,
    /// A varint that is not in its shortest form or too large.
    BadVarint,
    /// An index outside the string table or the base.
    BadIndex,
    /// A text that is not UTF-8.
    InvalidUtf8,
    /// The number part is not valid zstd or has another length.
    Compression,
    /// The tree is not a snapshot.
    Type(String),
    /// The snapshot cannot be encoded (for example it holds a CBOR tag).
    Encode(String),
    /// [`Settings::check`] failed.
    Settings,
}

impl DeltaError {
    /// True for every error that should close the connection (and show a
    /// red problem for the host): all but [`DeltaError::Gap`] and
    /// [`DeltaError::NeedFull`].
    pub fn is_protocol_error(&self) -> bool {
        !matches!(self, DeltaError::Gap | DeltaError::NeedFull)
    }
}

impl fmt::Display for DeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            DeltaError::Gap => "delta does not follow the last update",
            DeltaError::NeedFull => "delta without a full snapshot before it",
            DeltaError::Repeated => "index or map key twice",
            DeltaError::BadFloat => "float not finite",
            DeltaError::BadSeq => "sequence number 0",
            DeltaError::TooLarge => "number part too large",
            DeltaError::TableFull => "string table full",
            DeltaError::StringTooLong => "string too long",
            DeltaError::TreeTooLarge => "snapshot tree too large",
            DeltaError::TooDeep => "nested too deep",
            DeltaError::TooMany => "too many items",
            DeltaError::Truncated => "number part ends inside a token",
            DeltaError::TrailingBytes => "bytes after the last token",
            DeltaError::BadTag => "bad tag",
            DeltaError::BadVarint => "bad varint",
            DeltaError::BadIndex => "index out of range",
            DeltaError::InvalidUtf8 => "text not UTF-8",
            DeltaError::Compression => "bad compressed number part",
            DeltaError::Type(e) => return write!(f, "not a snapshot: {e}"),
            DeltaError::Encode(e) => return write!(f, "cannot encode: {e}"),
            DeltaError::Settings => "bad delta settings",
        };
        f.write_str(s)
    }
}

impl std::error::Error for DeltaError {}

const NULL: u8 = 0x00;
const FALSE: u8 = 0x01;
const TRUE: u8 = 0x02;
const UINT: u8 = 0x03;
const NINT: u8 = 0x04;
const FLOAT: u8 = 0x05;
const TEXT: u8 = 0x06;
const BYTES: u8 = 0x07;
const LIST: u8 = 0x08;
const MAP: u8 = 0x09;
const KEEP: u8 = 0x10;
const LIST_PATCH: u8 = 0x11;
const MAP_PATCH: u8 = 0x12;
const AT: u8 = 0x13;

/// zstd level of the number part.
const ZSTD_LEVEL: i32 = 3;

/// The largest zstd window the decoder accepts: 2^22 bytes, enough for a
/// number part of [`MAX_UPDATE`] bytes.
const ZSTD_WINDOW_LOG_MAX: u32 = 22;
const _: () = assert!(1 << ZSTD_WINDOW_LOG_MAX >= MAX_UPDATE);

/// Default time between two updates that carry the traffic part
/// (flows, interfaces, rates).
pub const DEFAULT_TRAFFIC_EVERY: Duration = Duration::from_secs(5);

/// Longest allowed time between two updates with the traffic part.
pub const MAX_TRAFFIC_EVERY: Duration = Duration::from_secs(60);

/// The settings of an [`Encoder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The traffic part of the snapshot (`collector`: flows, interfaces
    /// and rates) changes on every tick, so it goes out only this often.
    /// Rules, questions, devices and the rest go out with every update.
    pub traffic_every: Duration,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            traffic_every: DEFAULT_TRAFFIC_EVERY,
        }
    }
}

impl Settings {
    /// `traffic_every` is at most [`MAX_TRAFFIC_EVERY`].
    pub fn check(&self) -> Result<(), DeltaError> {
        if self.traffic_every <= MAX_TRAFFIC_EVERY {
            Ok(())
        } else {
            Err(DeltaError::Settings)
        }
    }
}

/// The string table of the sender.
#[derive(Default)]
struct Table {
    ids: HashMap<Vec<u8>, u64>,
    bytes: usize,
}

impl Table {
    fn id(&mut self, s: &[u8], added: &mut Vec<Bytes>) -> Result<u64, DeltaError> {
        if let Some(&id) = self.ids.get(s) {
            return Ok(id);
        }
        if self.ids.len() >= MAX_STRINGS || self.bytes.saturating_add(s.len()) > MAX_STRING_BYTES {
            return Err(DeltaError::TableFull);
        }
        let id = self.ids.len() as u64;
        self.ids.insert(s.to_vec(), id);
        self.bytes += s.len();
        added.push(Bytes(s.to_vec()));
        Ok(id)
    }
}

/// Writes the number part.
struct Writer<'a> {
    table: &'a mut Table,
    added: Vec<Bytes>,
    out: Zeroizing<Vec<u8>>,
}

impl Writer<'_> {
    fn varint(&mut self, mut n: u64) {
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                self.out.push(b);
                return;
            }
            self.out.push(b | 0x80);
        }
    }

    fn count(&mut self, tag: u8, n: usize) -> Result<(), DeltaError> {
        if n > MAX_LIST {
            return Err(DeltaError::TooMany);
        }
        self.out.push(tag);
        self.varint(n as u64);
        Ok(())
    }

    fn string(&mut self, tag: u8, s: &[u8]) -> Result<(), DeltaError> {
        let id = self.table.id(s, &mut self.added)?;
        self.out.push(tag);
        self.varint(id);
        Ok(())
    }

    /// One value, with no ops in it.
    fn value(&mut self, v: &Value, depth: usize) -> Result<(), DeltaError> {
        if depth > MAX_DEPTH {
            return Err(DeltaError::TooDeep);
        }
        match v {
            Value::Null => self.out.push(NULL),
            Value::Bool(false) => self.out.push(FALSE),
            Value::Bool(true) => self.out.push(TRUE),
            Value::Integer(i) => {
                let i = i128::from(*i);
                // A CBOR integer is from -2^64 to 2^64 - 1, so both fit.
                if i >= 0 {
                    self.out.push(UINT);
                    self.varint(u64::try_from(i).map_err(|_| DeltaError::BadVarint)?);
                } else {
                    self.out.push(NINT);
                    self.varint(u64::try_from(-1 - i).map_err(|_| DeltaError::BadVarint)?);
                }
            }
            Value::Float(f) => {
                // The receiver refuses a NaN or an infinity.
                let f = if f.is_finite() { *f } else { 0.0 };
                self.out.push(FLOAT);
                self.out.extend_from_slice(&f.to_bits().to_be_bytes());
            }
            Value::Text(s) => self.string(TEXT, &cut(s.as_bytes(), true))?,
            Value::Bytes(b) => self.string(BYTES, &cut(b, false))?,
            Value::Array(items) => {
                self.count(LIST, items.len())?;
                for x in items {
                    self.value(x, depth + 1)?;
                }
            }
            Value::Map(entries) => {
                self.count(MAP, entries.len())?;
                for (k, x) in entries {
                    self.value(k, depth + 1)?;
                    self.value(x, depth + 1)?;
                }
            }
            _ => return Err(DeltaError::Encode("a CBOR tag".into())),
        }
        Ok(())
    }

    /// The op that turns `old` into `new`.
    fn op(&mut self, old: &Value, new: &Value, depth: usize) -> Result<(), DeltaError> {
        if depth > MAX_DEPTH {
            return Err(DeltaError::TooDeep);
        }
        if old == new {
            self.out.push(KEEP);
            return Ok(());
        }
        match (old, new) {
            (Value::Array(o), Value::Array(n)) => {
                self.count(LIST_PATCH, n.len())?;
                // Each index of the base at most once: equal items of the
                // new list take the equal items of the base in order.
                let mut index: HashMap<Vec<u8>, std::collections::VecDeque<usize>> = HashMap::new();
                for (i, y) in o.iter().enumerate() {
                    index.entry(fingerprint(y)).or_default().push_back(i);
                }
                let mut used = vec![false; o.len()];
                for (j, x) in n.iter().enumerate() {
                    let same = index.get_mut(&fingerprint(x)).and_then(|q| {
                        while let Some(i) = q.pop_front() {
                            if !used[i] {
                                return Some(i);
                            }
                        }
                        None
                    });
                    if let Some(i) = same {
                        used[i] = true;
                        self.at(i);
                        self.out.push(KEEP);
                    } else if let Some(y) = o.get(j).filter(|y| !used[j] && same_kind(y, x)) {
                        used[j] = true;
                        self.at(j);
                        self.op(y, x, depth + 1)?;
                    } else {
                        self.value(x, depth + 1)?;
                    }
                }
            }
            (Value::Map(o), Value::Map(n)) => {
                self.count(MAP_PATCH, n.len())?;
                let index = fingerprints(o.iter().map(|(k, _)| k));
                for (k, x) in n {
                    match index.get(&fingerprint(k)) {
                        Some(&i) => {
                            self.at(i);
                            self.op(&o[i].1, x, depth + 1)?;
                        }
                        None => {
                            self.value(k, depth + 1)?;
                            self.value(x, depth + 1)?;
                        }
                    }
                }
            }
            _ => self.value(new, depth)?,
        }
        Ok(())
    }

    fn at(&mut self, i: usize) {
        self.out.push(AT);
        self.varint(i as u64);
    }
}

fn same_kind(a: &Value, b: &Value) -> bool {
    matches!(
        (a, b),
        (Value::Array(_), Value::Array(_)) | (Value::Map(_), Value::Map(_))
    )
}

/// The encoded bytes of a value, to find equal values. Floats compare by
/// their bits here, which is what the receiver gets.
fn fingerprint(v: &Value) -> Vec<u8> {
    let mut b = Vec::new();
    // Writing a value into a Vec only fails for a value deeper than the
    // encoder allows; then it is never found, and is sent as a new value.
    let _ = ciborium::into_writer(v, &mut b);
    b
}

/// The first index of each distinct value.
fn fingerprints<'a>(values: impl Iterator<Item = &'a Value>) -> HashMap<Vec<u8>, usize> {
    let mut m = HashMap::new();
    for (i, v) in values.enumerate() {
        m.entry(fingerprint(v)).or_insert(i);
    }
    m
}

/// Makes the updates of one host's snapshots for one receiver.
pub struct Encoder {
    settings: Settings,
    table: Table,
    last: Option<Value>,
    /// The traffic part of the last update, and when it was taken.
    traffic: Option<(Collector, Instant)>,
    seq: u64,
    full_next: bool,
}

impl Encoder {
    pub fn new(settings: Settings) -> Result<Encoder, DeltaError> {
        settings.check()?;
        Ok(Encoder {
            settings,
            table: Table::default(),
            last: None,
            traffic: None,
            seq: 0,
            full_next: true,
        })
    }

    /// The next update is a full snapshot: after the receiver saw a gap,
    /// or after the sender dropped an update.
    pub fn force_full(&mut self) {
        self.full_next = true;
    }

    /// The update for `snapshot`, which was taken `age_ms` ago. `now`
    /// decides if the traffic part is due ([`Settings::traffic_every`]).
    ///
    /// On an error the encoder forgets its state, so the next update is
    /// full.
    pub fn encode(
        &mut self,
        snapshot: &Snapshot,
        age_ms: u64,
        now: Instant,
    ) -> Result<UpdateV1, DeltaError> {
        let r = self.encode_inner(snapshot, age_ms, now);
        if r.is_err() {
            self.table = Table::default();
            self.last = None;
            self.traffic = None;
            self.full_next = true;
        }
        r
    }

    fn encode_inner(
        &mut self,
        snapshot: &Snapshot,
        age_ms: u64,
        now: Instant,
    ) -> Result<UpdateV1, DeltaError> {
        let full = self.full_next || self.last.is_none();
        let old_traffic = self.traffic.as_ref().filter(|(_, at)| {
            !full && now.saturating_duration_since(*at) < self.settings.traffic_every
        });
        let tree = match old_traffic {
            Some((collector, _)) => {
                let mut s = snapshot.clone();
                s.collector = collector.clone();
                to_tree(&s)?
            }
            None => to_tree(snapshot)?,
        };
        let traffic_due = old_traffic.is_none();
        // The receiver refuses a tree over its limits (copies made by
        // `keep` count, so its size is the size of the whole tree): refuse
        // it here, before anything is sent.
        let (nodes, bytes) = sent_size(&tree);
        if nodes > MAX_TREE_NODES || bytes > MAX_TREE_BYTES {
            return Err(DeltaError::TreeTooLarge);
        }

        let (full, added, tokens) = match self.last.as_ref().filter(|_| !full) {
            Some(last) => match write(&mut self.table, |w| w.op(last, &tree, 0)) {
                Ok((added, tokens)) => (false, added, tokens),
                Err(DeltaError::TableFull) => {
                    self.table = Table::default();
                    let (added, tokens) = write(&mut self.table, |w| w.value(&tree, 0))?;
                    (true, added, tokens)
                }
                Err(e) => return Err(e),
            },
            None => {
                self.table = Table::default();
                let (added, tokens) = write(&mut self.table, |w| w.value(&tree, 0))?;
                (true, added, tokens)
            }
        };
        if tokens.len() > MAX_UPDATE {
            return Err(DeltaError::TooLarge);
        }
        let numbers = zstd::bulk::compress(&tokens, ZSTD_LEVEL)
            .map_err(|e| DeltaError::Encode(e.to_string()))?;
        let update = UpdateV1 {
            seq: self.seq.saturating_add(1),
            full,
            age_ms,
            strings: added,
            numbers_len: tokens.len() as u32,
            numbers: Bytes(numbers),
        };
        // The whole message, strings included, must fit in one transport
        // update; else nothing is committed.
        if update.wire_len_bound() > MAX_UPDATE {
            return Err(DeltaError::TooLarge);
        }
        self.seq = update.seq;
        self.last = Some(tree);
        self.full_next = false;
        if traffic_due {
            self.traffic = Some((snapshot.collector.clone(), now));
        }
        Ok(update)
    }
}

/// Runs `f` on a writer. On an error the strings it added are taken out
/// of the table again.
fn write(
    table: &mut Table,
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), DeltaError>,
) -> Result<(Vec<Bytes>, Zeroizing<Vec<u8>>), DeltaError> {
    let mut w = Writer {
        table,
        added: Vec::new(),
        out: Zeroizing::new(Vec::new()),
    };
    match f(&mut w) {
        Ok(()) => Ok((w.added, w.out)),
        Err(e) => {
            for s in &w.added {
                w.table.ids.remove(&s.0);
                w.table.bytes -= s.0.len();
            }
            Err(e)
        }
    }
}

fn to_tree(s: &Snapshot) -> Result<Value, DeltaError> {
    Value::serialized(s).map_err(|e| DeltaError::Encode(e.to_string()))
}

/// Applies the updates of one host, in order.
#[derive(Default, Clone)]
pub struct Decoder {
    table: Vec<Vec<u8>>,
    table_bytes: usize,
    tree: Option<Value>,
    seq: u64,
}

impl Decoder {
    pub fn new() -> Decoder {
        Decoder::default()
    }

    /// True when the decoder has a tree, so a delta can apply.
    pub fn has_snapshot(&self) -> bool {
        self.tree.is_some()
    }

    /// Applies `u` and gives the whole snapshot after it (with ages, see
    /// [`from_ages`]). On an error nothing changes, except that a
    /// [`DeltaError::Gap`] drops the tree: the decoder then waits for a
    /// full snapshot.
    pub fn apply(&mut self, u: &UpdateV1) -> Result<Snapshot, DeltaError> {
        let len = u.numbers_len as usize;
        if len > MAX_UPDATE || u.numbers.0.len() > MAX_UPDATE {
            return Err(DeltaError::TooLarge);
        }
        self.check_seq(u.seq, u.full)?;
        let tokens = decompress(&u.numbers.0, len)?;
        self.apply_tokens(u.seq, u.full, &u.strings, &tokens)
    }

    fn check_seq(&mut self, seq: u64, full: bool) -> Result<(), DeltaError> {
        if full {
            // A full update always starts over, whatever came before: the
            // peer may have a new encoder (a reconnect or a new
            // subscription). Noise already refuses replayed messages.
            if seq == 0 {
                return Err(DeltaError::BadSeq);
            }
            return Ok(());
        }
        if self.tree.is_none() {
            return Err(DeltaError::NeedFull);
        }
        if Some(seq) != self.seq.checked_add(1) {
            self.tree = None;
            return Err(DeltaError::Gap);
        }
        Ok(())
    }

    /// [`Decoder::apply`] with the number part already decompressed. For
    /// the fuzz targets and tests; [`Decoder::apply`] is the normal way.
    pub fn apply_plain(
        &mut self,
        seq: u64,
        full: bool,
        strings: &[Bytes],
        numbers: &[u8],
    ) -> Result<Snapshot, DeltaError> {
        self.check_seq(seq, full)?;
        self.apply_tokens(seq, full, strings, numbers)
    }

    fn apply_tokens(
        &mut self,
        seq: u64,
        full: bool,
        strings: &[Bytes],
        numbers: &[u8],
    ) -> Result<Snapshot, DeltaError> {
        if numbers.len() > MAX_UPDATE {
            return Err(DeltaError::TooLarge);
        }
        // The new table is the old one (none for a full update) plus the
        // additions; it is committed only on success.
        let (base_len, base_bytes) = if full {
            (0, 0)
        } else {
            (self.table.len(), self.table_bytes)
        };
        let mut bytes = base_bytes;
        for s in strings {
            if s.0.len() > MAX_STRING {
                return Err(DeltaError::StringTooLong);
            }
            bytes = bytes.saturating_add(s.0.len());
        }
        if base_len.saturating_add(strings.len()) > MAX_STRINGS || bytes > MAX_STRING_BYTES {
            return Err(DeltaError::TableFull);
        }
        let old: &[Vec<u8>] = &self.table[..base_len];
        let table = Strings { old, new: strings };
        let mut r = Reader {
            b: numbers,
            pos: 0,
            table,
            nodes: 0,
            bytes: 0,
        };
        let base = if full { None } else { self.tree.as_ref() };
        let tree = r.op(base, 0)?;
        if r.pos != numbers.len() {
            return Err(DeltaError::TrailingBytes);
        }
        let snapshot: Snapshot = tree
            .deserialized()
            .map_err(|e| DeltaError::Type(e.to_string()))?;
        // Commit.
        self.table.truncate(base_len);
        self.table.extend(strings.iter().map(|s| s.0.clone()));
        self.table_bytes = bytes;
        self.tree = Some(tree);
        self.seq = seq;
        Ok(snapshot)
    }
}

fn decompress(data: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, DeltaError> {
    let mut d = zstd::bulk::Decompressor::new().map_err(|_| DeltaError::Compression)?;
    d.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(
        ZSTD_WINDOW_LOG_MAX,
    ))
    .map_err(|_| DeltaError::Compression)?;
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    let n = d
        .decompress_to_buffer(data, &mut *out)
        .map_err(|_| DeltaError::Compression)?;
    if n != len || out.len() != len {
        return Err(DeltaError::Compression);
    }
    Ok(out)
}

/// The string table while an update is read: the old entries, then the
/// additions of this update.
struct Strings<'a> {
    old: &'a [Vec<u8>],
    new: &'a [Bytes],
}

impl Strings<'_> {
    fn get(&self, id: u64) -> Option<&[u8]> {
        let id = usize::try_from(id).ok()?;
        match id.checked_sub(self.old.len()) {
            None => self.old.get(id).map(|s| s.as_slice()),
            Some(i) => self.new.get(i).map(|s| s.0.as_slice()),
        }
    }
}

/// Reads the number part.
struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
    table: Strings<'a>,
    nodes: usize,
    bytes: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, DeltaError> {
        let b = *self.b.get(self.pos).ok_or(DeltaError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn peek(&self) -> Result<u8, DeltaError> {
        self.b.get(self.pos).copied().ok_or(DeltaError::Truncated)
    }

    fn varint(&mut self) -> Result<u64, DeltaError> {
        let mut n = 0u64;
        for i in 0..10 {
            let b = self.byte()?;
            let part = u64::from(b & 0x7f);
            if i == 9 && part > 1 {
                return Err(DeltaError::BadVarint);
            }
            n |= part << (7 * i);
            if b & 0x80 == 0 {
                // Shortest form: no zero byte at the end, except for 0.
                if i > 0 && b == 0 {
                    return Err(DeltaError::BadVarint);
                }
                return Ok(n);
            }
        }
        Err(DeltaError::BadVarint)
    }

    fn count(&mut self) -> Result<usize, DeltaError> {
        let n = self.varint()?;
        match usize::try_from(n) {
            Ok(n) if n <= MAX_LIST => Ok(n),
            _ => Err(DeltaError::TooMany),
        }
    }

    fn charge(&mut self, nodes: usize, bytes: usize) -> Result<(), DeltaError> {
        self.nodes = self.nodes.saturating_add(nodes);
        self.bytes = self.bytes.saturating_add(bytes);
        if self.nodes > MAX_TREE_NODES || self.bytes > MAX_TREE_BYTES {
            return Err(DeltaError::TreeTooLarge);
        }
        Ok(())
    }

    fn string(&mut self) -> Result<&[u8], DeltaError> {
        let id = self.varint()?;
        let s = self.table.get(id).ok_or(DeltaError::BadIndex)?;
        Ok(s)
    }

    /// One value; an op tag is refused.
    fn value(&mut self, depth: usize) -> Result<Value, DeltaError> {
        if depth > MAX_DEPTH {
            return Err(DeltaError::TooDeep);
        }
        let tag = self.byte()?;
        self.value_after(tag, depth)
    }

    fn value_after(&mut self, tag: u8, depth: usize) -> Result<Value, DeltaError> {
        self.charge(1, 0)?;
        Ok(match tag {
            NULL => Value::Null,
            FALSE => Value::Bool(false),
            TRUE => Value::Bool(true),
            UINT => Value::Integer(self.varint()?.into()),
            NINT => {
                let n = self.varint()?;
                let i = -1 - i128::from(n);
                Value::Integer(i.try_into().map_err(|_| DeltaError::BadVarint)?)
            }
            FLOAT => {
                let end = self.pos.checked_add(8).ok_or(DeltaError::Truncated)?;
                let raw = self.b.get(self.pos..end).ok_or(DeltaError::Truncated)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(raw);
                self.pos = end;
                let f = f64::from_bits(u64::from_be_bytes(a));
                if !f.is_finite() {
                    return Err(DeltaError::BadFloat);
                }
                Value::Float(f)
            }
            TEXT => {
                let s = self.string()?;
                let s = std::str::from_utf8(s)
                    .map_err(|_| DeltaError::InvalidUtf8)?
                    .to_owned();
                self.charge(0, s.len())?;
                Value::Text(s)
            }
            BYTES => {
                let s = self.string()?.to_vec();
                self.charge(0, s.len())?;
                Value::Bytes(s)
            }
            LIST => {
                let n = self.count()?;
                let mut items = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Value::Array(items)
            }
            MAP => {
                let n = self.count()?;
                let mut entries = Vec::with_capacity(n.min(1024));
                let mut keys = HashSet::with_capacity(n.min(1024));
                for _ in 0..n {
                    let k = self.value(depth + 1)?;
                    if !keys.insert(fingerprint(&k)) {
                        return Err(DeltaError::Repeated);
                    }
                    let v = self.value(depth + 1)?;
                    entries.push((k, v));
                }
                Value::Map(entries)
            }
            _ => return Err(DeltaError::BadTag),
        })
    }

    /// One op against `base`; with no base only a value.
    fn op(&mut self, base: Option<&Value>, depth: usize) -> Result<Value, DeltaError> {
        if depth > MAX_DEPTH {
            return Err(DeltaError::TooDeep);
        }
        let tag = self.byte()?;
        match (tag, base) {
            (KEEP, Some(b)) => {
                let (nodes, bytes) = size(b);
                self.charge(nodes, bytes)?;
                Ok(b.clone())
            }
            (LIST_PATCH, Some(Value::Array(old))) => {
                self.charge(1, 0)?;
                let n = self.count()?;
                let mut items = Vec::with_capacity(n.min(1024));
                let mut used = HashSet::new();
                for _ in 0..n {
                    if self.peek()? == AT {
                        self.pos += 1;
                        let i = self.index(old.len())?;
                        if !used.insert(i) {
                            return Err(DeltaError::Repeated);
                        }
                        items.push(self.op(Some(&old[i]), depth + 1)?);
                    } else {
                        items.push(self.value(depth + 1)?);
                    }
                }
                Ok(Value::Array(items))
            }
            (MAP_PATCH, Some(Value::Map(old))) => {
                self.charge(1, 0)?;
                let n = self.count()?;
                let mut entries = Vec::with_capacity(n.min(1024));
                // Fingerprints of the keys, so no key comes twice (also not
                // a new key equal to a key taken with `at`).
                let mut keys = HashSet::with_capacity(n.min(1024));
                for _ in 0..n {
                    if self.peek()? == AT {
                        self.pos += 1;
                        let i = self.index(old.len())?;
                        let (k, v) = &old[i];
                        let (nodes, bytes) = size(k);
                        self.charge(nodes, bytes)?;
                        if !keys.insert(fingerprint(k)) {
                            return Err(DeltaError::Repeated);
                        }
                        let k = k.clone();
                        entries.push((k, self.op(Some(v), depth + 1)?));
                    } else {
                        let k = self.value(depth + 1)?;
                        if !keys.insert(fingerprint(&k)) {
                            return Err(DeltaError::Repeated);
                        }
                        let v = self.value(depth + 1)?;
                        entries.push((k, v));
                    }
                }
                Ok(Value::Map(entries))
            }
            (KEEP | LIST_PATCH | MAP_PATCH | AT, _) => Err(DeltaError::BadTag),
            (tag, _) => self.value_after(tag, depth),
        }
    }

    fn index(&mut self, len: usize) -> Result<usize, DeltaError> {
        let i = self.varint()?;
        match usize::try_from(i) {
            Ok(i) if i < len => Ok(i),
            _ => Err(DeltaError::BadIndex),
        }
    }
}

/// Bytes of the hash in the suffix of a cut string.
const CUT_HASH: usize = 16;

/// Bytes the suffix of a cut string takes: `~` and the hash in hex.
const CUT_SUFFIX: usize = 1 + 2 * CUT_HASH;

/// A string as the sender writes it. A string of at most [`MAX_STRING`]
/// bytes stays as it is. A longer one is cut to `MAX_STRING - 33` bytes
/// (for text, back to a char boundary) and gets `~` and 32 hex digits of
/// the BLAKE3 hash of the full string. So two long strings that share
/// their first 4096 bytes stay different, and a map with two such keys
/// does not get the same key twice on the receiver.
fn cut(b: &[u8], text: bool) -> std::borrow::Cow<'_, [u8]> {
    if b.len() <= MAX_STRING {
        return std::borrow::Cow::Borrowed(b);
    }
    let mut end = MAX_STRING - CUT_SUFFIX;
    // A `&str` given as bytes: step back to the start of a char.
    while text && end > 0 && (b[end] & 0xC0) == 0x80 {
        end -= 1;
    }
    let mut out = Vec::with_capacity(end + CUT_SUFFIX);
    out.extend_from_slice(&b[..end]);
    out.push(b'~');
    for x in &blake3::hash(b).as_bytes()[..CUT_HASH] {
        out.extend_from_slice(format!("{x:02x}").as_bytes());
    }
    std::borrow::Cow::Owned(out)
}

/// [`size`] of a tree the encoder will send: strings as [`cut`] writes
/// them.
fn sent_size(v: &Value) -> (usize, usize) {
    match v {
        Value::Text(s) => (1, cut(s.as_bytes(), true).len()),
        Value::Bytes(b) => (1, cut(b, false).len()),
        Value::Array(items) => items.iter().fold((1, 0), |(n, b), x| {
            let (xn, xb) = sent_size(x);
            (n.saturating_add(xn), b.saturating_add(xb))
        }),
        Value::Map(entries) => entries.iter().fold((1, 0), |(n, b), (k, x)| {
            let (kn, kb) = sent_size(k);
            let (xn, xb) = sent_size(x);
            (
                n.saturating_add(kn).saturating_add(xn),
                b.saturating_add(kb).saturating_add(xb),
            )
        }),
        _ => (1, 0),
    }
}

/// Nodes and string bytes of a tree the decoder built (so its depth is
/// bounded).
fn size(v: &Value) -> (usize, usize) {
    match v {
        Value::Text(s) => (1, s.len()),
        Value::Bytes(b) => (1, b.len()),
        Value::Array(items) => items.iter().fold((1, 0), |(n, b), x| {
            let (xn, xb) = size(x);
            (n.saturating_add(xn), b.saturating_add(xb))
        }),
        Value::Map(entries) => entries.iter().fold((1, 0), |(n, b), (k, x)| {
            let (kn, kb) = size(k);
            let (xn, xb) = size(x);
            (
                n.saturating_add(kn).saturating_add(xn),
                b.saturating_add(kb).saturating_add(xb),
            )
        }),
        _ => (1, 0),
    }
}

/// Turns the times of a snapshot into ages, before it goes on the network.
/// `now` is the host's clock in Unix seconds when the snapshot was taken.
///
/// - The end of a rule (`until`) becomes the seconds left (0 when it is
///   over).
/// - `first_seen` and `last_seen` of a device become seconds ago.
///
/// Question ages (`since`) are ages already.
pub fn to_ages(s: &mut Snapshot, now: u64) {
    for r in &mut s.rules.rules {
        if let Some(t) = &mut r.until {
            *t = t.saturating_sub(now);
        }
    }
    for d in &mut s.devices {
        d.first_seen = now.saturating_sub(d.first_seen);
        d.last_seen = now.saturating_sub(d.last_seen);
    }
}

/// Turns the ages of a received snapshot into times of the receiver's
/// clock. `taken` is when the snapshot was taken, in the receiver's Unix
/// seconds: its own receive time minus [`UpdateV1::age_ms`].
pub fn from_ages(s: &mut Snapshot, taken: u64) {
    for r in &mut s.rules.rules {
        if let Some(t) = &mut r.until {
            *t = taken.saturating_add(*t);
        }
    }
    for d in &mut s.devices {
        d.first_seen = taken.saturating_sub(d.first_seen);
        d.last_seen = taken.saturating_sub(d.last_seen);
    }
}

#[cfg(test)]
mod tests;
