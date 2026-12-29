//! The hub store: a [`sockowl_fleet::store::Store`] with the partitions
//! of the minimal hub. It holds no host data.
//!
//! | Partition | Stream id | `seq` | Value |
//! |---|---|---|---|
//! | `manifest` | the fleet fingerprint | the manifest `seq` | 0: the genesis file as received; from 1: the version event, checked before it is stored |
//! | `timestamps` | the member's Noise key | 0 | the last accepted TAI64N (12 bytes) |
//! | `confirmed` | the member's Noise key | 0 | the address of its last confirmed session |
//! | `state` | the member's Noise key | 0 | its last signed state statement (S25) |
//! | `beacons` | the member's Noise key | 0 | its last beacon counter (S25) |
//! | `proposals` | the proposal id | 0 | the signed proposal (phase 1b) |
//!
//! The timestamps are read into memory at open; a write is durable (one
//! batch, one `fsync`) before [`TimestampStore::store`] returns. A
//! timestamp that fails its tag marks its member damaged: the hub refuses
//! that member's handshakes until an admin resets the timestamp, because
//! an unknown last timestamp would allow a replay of an old message 1.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::IpAddr;
use std::path::Path;

use sockowl_fleet::Secret;
use sockowl_fleet::store::{HUB_STORE_CONTEXT, Key, STREAM_ID_LEN, Store, StoreError, StoreKey};
use sockowl_proto::Hash;
use sockowl_proto::cbor::{self, Bytes};
use sockowl_transport::{Tai64N, TimestampStore};
use zeroize::Zeroizing;

pub const MANIFEST: &str = "manifest";
pub const TIMESTAMPS: &str = "timestamps";
pub const CONFIRMED: &str = "confirmed";
pub const STATE: &str = "state";
pub const BEACONS: &str = "beacons";
pub const PROPOSALS: &str = "proposals";

/// The partitions of the hub store.
pub const PARTITIONS: [&str; 6] = [MANIFEST, TIMESTAMPS, CONFIRMED, STATE, BEACONS, PROPOSALS];

/// Most entries read from one partition at open. The members of a
/// manifest bound the real count ([`sockowl_fleet::manifest::MAX_MEMBERS`]);
/// a store with more is read in part.
pub const MAX_ENTRIES: usize = 4 * sockowl_fleet::manifest::MAX_MEMBERS;

/// A damaged entry: the stream it belongs to (None if its key is
/// damaged too) and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Damage {
    pub partition: &'static str,
    pub stream: Option<[u8; STREAM_ID_LEN]>,
    pub why: String,
}

/// A stored proposal: its id and the signed bytes, or the error of that
/// entry.
pub type Proposal = Result<([u8; 32], Zeroizing<Vec<u8>>), StoreError>;

/// The hub store. See the module documentation.
#[derive(Debug)]
pub struct HubStore {
    store: Store,
    last: HashMap<[u8; 32], Tai64N>,
    /// Members whose timestamp failed: refused until a reset.
    damaged: BTreeMap<[u8; 32], String>,
    confirmed: HashMap<[u8; 32], IpAddr>,
}

fn key(stream: &[u8; STREAM_ID_LEN]) -> Key {
    Key::new(*stream, 0)
}

fn damage(partition: &'static str, e: &StoreError) -> Damage {
    let stream = match e {
        StoreError::Tag { key, .. }
        | StoreError::Cbor { key, .. }
        | StoreError::Size { key, .. } => Some(key.stream),
        _ => None,
    };
    Damage {
        partition,
        stream,
        why: e.to_string(),
    }
}

impl HubStore {
    /// Opens the store in `dir` with the store key derived from the hub
    /// disk key. Returns the damaged entries found in the timestamps and
    /// the confirmed table; an error of the whole store is an `Err`.
    pub fn open(dir: &Path, disk_key: &Secret) -> Result<(HubStore, Vec<Damage>), StoreError> {
        let store = Store::open(
            dir,
            StoreKey::derive(disk_key, HUB_STORE_CONTEXT),
            &PARTITIONS,
        )?;
        let mut s = HubStore {
            store,
            last: HashMap::new(),
            damaged: BTreeMap::new(),
            confirmed: HashMap::new(),
        };
        let mut found = Vec::new();
        for e in s.store.scan(TIMESTAMPS, None, MAX_ENTRIES)? {
            let parsed = e.and_then(|(k, v)| {
                let b: Bytes = cbor::from_slice(&v).map_err(|err| StoreError::Cbor {
                    partition: TIMESTAMPS.into(),
                    key: k,
                    err,
                })?;
                let ts = Tai64N::from_bytes(&b.0).map_err(|_| StoreError::Size {
                    partition: TIMESTAMPS.into(),
                    key: k,
                    len: b.0.len(),
                })?;
                Ok((k, ts))
            });
            match parsed {
                Ok((k, ts)) if k.seq == 0 => {
                    s.last.insert(k.stream, ts);
                }
                Ok((k, _)) => found.push(Damage {
                    partition: TIMESTAMPS,
                    stream: Some(k.stream),
                    why: format!("timestamp at seq {}", k.seq),
                }),
                Err(e) => {
                    let d = damage(TIMESTAMPS, &e);
                    if let Some(m) = d.stream {
                        s.damaged.insert(m, d.why.clone());
                    }
                    found.push(d);
                }
            }
        }
        for e in s.store.scan(CONFIRMED, None, MAX_ENTRIES)? {
            let parsed = e.and_then(|(k, v)| {
                let a: IpAddr = cbor::from_slice(&v).map_err(|err| StoreError::Cbor {
                    partition: CONFIRMED.into(),
                    key: k,
                    err,
                })?;
                Ok((k, a))
            });
            match parsed {
                Ok((k, a)) => {
                    s.confirmed.insert(k.stream, a);
                }
                Err(e) => found.push(damage(CONFIRMED, &e)),
            }
        }
        Ok((s, found))
    }

    /// True if the timestamp of `member` failed its check.
    pub fn is_damaged(&self, member: &[u8; 32]) -> bool {
        self.damaged.contains_key(member)
    }

    /// The members whose timestamp failed, and why.
    pub fn damaged(&self) -> impl Iterator<Item = (&[u8; 32], &String)> {
        self.damaged.iter()
    }

    /// The stored manifest version `seq` of `fleet`, if any.
    pub fn manifest(
        &self,
        fleet: &Hash,
        seq: u64,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        self.store.get(MANIFEST, &Key::new(fleet.0, seq))
    }

    /// Stores manifest version `seq` of `fleet` (the bytes as received:
    /// the genesis file at 0, a version event after it). Durable before it
    /// returns, so a version is stored before it becomes the head.
    pub fn put_manifest(&mut self, fleet: &Hash, seq: u64, raw: &[u8]) -> Result<(), StoreError> {
        let mut b = self.store.batch();
        b.put(MANIFEST, &Key::new(fleet.0, seq), raw)?;
        b.commit()
    }

    /// The address of the last confirmed session of each member.
    pub fn confirmed(&self) -> impl Iterator<Item = (&[u8; 32], &IpAddr)> {
        self.confirmed.iter()
    }

    /// Records the address of a confirmed session of `member`. Writes
    /// only when it changed.
    pub fn put_confirmed(&mut self, member: &[u8; 32], addr: IpAddr) -> Result<(), StoreError> {
        if self.confirmed.get(member) == Some(&addr) {
            return Ok(());
        }
        let value = cbor::to_vec(&addr).map_err(|err| StoreError::Cbor {
            partition: CONFIRMED.into(),
            key: key(member),
            err,
        })?;
        let mut b = self.store.batch();
        b.put(CONFIRMED, &key(member), &value)?;
        b.commit()?;
        self.confirmed.insert(*member, addr);
        Ok(())
    }

    /// The last signed state statement of `member`.
    pub fn state(&self, member: &[u8; 32]) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        self.store.get(STATE, &key(member))
    }

    /// Stores the last signed state statement of `member` (CBOR as
    /// received).
    pub fn put_state(&mut self, member: &[u8; 32], raw: &[u8]) -> Result<(), StoreError> {
        let mut b = self.store.batch();
        b.put(STATE, &key(member), raw)?;
        b.commit()
    }

    /// The last beacon counter of `member`.
    pub fn beacon_counter(&self, member: &[u8; 32]) -> Result<Option<u64>, StoreError> {
        match self.store.get(BEACONS, &key(member))? {
            None => Ok(None),
            Some(v) => cbor::from_slice(&v)
                .map(Some)
                .map_err(|err| StoreError::Cbor {
                    partition: BEACONS.into(),
                    key: key(member),
                    err,
                }),
        }
    }

    pub fn put_beacon_counter(
        &mut self,
        member: &[u8; 32],
        counter: u64,
    ) -> Result<(), StoreError> {
        let value = cbor::to_vec(&counter).map_err(|err| StoreError::Cbor {
            partition: BEACONS.into(),
            key: key(member),
            err,
        })?;
        let mut b = self.store.batch();
        b.put(BEACONS, &key(member), &value)?;
        b.commit()
    }

    /// The open proposals (empty in phase 1): id and the signed bytes.
    pub fn proposals(&self) -> Result<Vec<Proposal>, StoreError> {
        Ok(self
            .store
            .scan(PROPOSALS, None, MAX_ENTRIES)?
            .into_iter()
            .map(|e| e.map(|(k, v)| (k.stream, v)))
            .collect())
    }

    pub fn put_proposal(&mut self, id: &[u8; 32], raw: &[u8]) -> Result<(), StoreError> {
        let mut b = self.store.batch();
        b.put(PROPOSALS, &key(id), raw)?;
        b.commit()
    }

    pub fn remove_proposal(&mut self, id: &[u8; 32]) -> Result<(), StoreError> {
        let mut b = self.store.batch();
        b.remove(PROPOSALS, &key(id))?;
        b.commit()
    }

    /// Bytes of the store on disk.
    pub fn disk_space(&self) -> u64 {
        self.store.disk_space()
    }

    /// The store itself, for tests of damaged values.
    #[doc(hidden)]
    pub fn raw_for_tests(&self) -> &Store {
        &self.store
    }
}

fn store_err(e: StoreError) -> io::Error {
    io::Error::other(e.to_string())
}

impl TimestampStore for HubStore {
    fn last(&self, peer: &[u8; 32]) -> Option<Tai64N> {
        self.last.get(peer).copied()
    }

    fn store(&mut self, peer: &[u8; 32], ts: Tai64N) -> io::Result<()> {
        if self.damaged.contains_key(peer) {
            return Err(io::Error::other(
                "the stored timestamp is damaged; reset it",
            ));
        }
        let value = cbor::to_vec(&Bytes(ts.to_bytes().to_vec())).map_err(io::Error::other)?;
        let mut b = self.store.batch();
        b.put(TIMESTAMPS, &key(peer), &value).map_err(store_err)?;
        b.commit().map_err(store_err)?;
        self.last.insert(*peer, ts);
        Ok(())
    }

    /// Forgets the timestamp of `peer`, also a damaged one.
    fn reset(&mut self, peer: &[u8; 32]) -> io::Result<()> {
        let mut b = self.store.batch();
        b.remove(TIMESTAMPS, &key(peer)).map_err(store_err)?;
        b.commit().map_err(store_err)?;
        self.last.remove(peer);
        self.damaged.remove(peer);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::time::{Duration, SystemTime};

    fn disk() -> Secret {
        Secret::from_bytes([9; 32])
    }

    fn at(secs: u64) -> Tai64N {
        Tai64N::from_system_time(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
    }

    #[test]
    fn everything_survives_a_restart() {
        let t = TempDir::new("store-restart");
        let dir = t.0.join("store");
        let fleet = Hash([5; 32]);
        {
            let (mut s, d) = HubStore::open(&dir, &disk()).unwrap();
            assert!(d.is_empty());
            s.store(&[1; 32], at(100)).unwrap();
            s.store(&[2; 32], at(200)).unwrap();
            s.put_manifest(&fleet, 0, &cbor::to_vec(&Bytes(vec![1, 2, 3])).unwrap())
                .unwrap();
            s.put_confirmed(&[1; 32], "10.0.0.1".parse().unwrap())
                .unwrap();
            s.put_state(&[1; 32], &cbor::to_vec(&"state").unwrap())
                .unwrap();
            s.put_beacon_counter(&[1; 32], 7).unwrap();
            s.put_proposal(&[3; 32], &cbor::to_vec(&"proposal").unwrap())
                .unwrap();
        }
        let (mut s, d) = HubStore::open(&dir, &disk()).unwrap();
        assert!(d.is_empty());
        assert_eq!(s.last(&[1; 32]), Some(at(100)));
        assert_eq!(s.last(&[2; 32]), Some(at(200)));
        assert_eq!(s.last(&[3; 32]), None);
        let m = s.manifest(&fleet, 0).unwrap().unwrap();
        assert_eq!(&m[..], &cbor::to_vec(&Bytes(vec![1, 2, 3])).unwrap()[..]);
        assert!(s.manifest(&fleet, 1).unwrap().is_none());
        let c: Vec<_> = s.confirmed().map(|(k, a)| (*k, *a)).collect();
        assert_eq!(c, [([1; 32], "10.0.0.1".parse().unwrap())]);
        assert!(s.state(&[1; 32]).unwrap().is_some());
        assert_eq!(s.beacon_counter(&[1; 32]).unwrap(), Some(7));
        let p = s.proposals().unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].as_ref().unwrap().0, [3; 32]);
        s.remove_proposal(&[3; 32]).unwrap();
        s.reset(&[2; 32]).unwrap();
        drop(s);
        let (s, _) = HubStore::open(&dir, &disk()).unwrap();
        assert!(s.proposals().unwrap().is_empty());
        assert_eq!(s.last(&[2; 32]), None);
    }

    #[test]
    fn a_changed_timestamp_marks_its_member_until_a_reset() {
        let t = TempDir::new("store-damage");
        let dir = t.0.join("store");
        {
            let (mut s, _) = HubStore::open(&dir, &disk()).unwrap();
            s.store(&[1; 32], at(100)).unwrap();
            s.store(&[2; 32], at(100)).unwrap();
            s.raw_for_tests()
                .flip_for_tests(TIMESTAMPS, &key(&[1; 32]), 30)
                .unwrap();
        }
        let (mut s, d) = HubStore::open(&dir, &disk()).unwrap();
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].stream, Some([1; 32]));
        assert!(s.is_damaged(&[1; 32]));
        assert!(!s.is_damaged(&[2; 32]));
        assert_eq!(s.last(&[1; 32]), None);
        assert!(s.store(&[1; 32], at(300)).is_err());
        s.reset(&[1; 32]).unwrap();
        assert!(!s.is_damaged(&[1; 32]));
        s.store(&[1; 32], at(300)).unwrap();
        assert_eq!(s.last(&[1; 32]), Some(at(300)));
    }

    #[test]
    fn a_short_sealed_value_or_a_wrong_timestamp_length_marks_its_member() {
        let t = TempDir::new("store-size");
        let dir = t.0.join("store");
        {
            let (mut s, _) = HubStore::open(&dir, &disk()).unwrap();
            s.store(&[1; 32], at(100)).unwrap();
            s.store(&[2; 32], at(100)).unwrap();
            s.store(&[3; 32], at(100)).unwrap();
            // Member 1: a sealed value cut to less than a nonce and a tag.
            s.raw_for_tests()
                .insert_raw_for_tests(TIMESTAMPS, &key(&[1; 32]).to_bytes(), &[0u8; 20])
                .unwrap();
            // Member 2: a valid tag over CBOR bytes of a wrong length.
            let mut b = s.raw_for_tests().batch();
            b.put(
                TIMESTAMPS,
                &key(&[2; 32]),
                &cbor::to_vec(&Bytes(vec![7; 11])).unwrap(),
            )
            .unwrap();
            b.commit().unwrap();
        }
        let (mut s, d) = HubStore::open(&dir, &disk()).unwrap();
        assert_eq!(d.len(), 2, "{d:?}");
        let streams: Vec<_> = d.iter().map(|x| x.stream).collect();
        assert!(streams.contains(&Some([1; 32])), "{d:?}");
        assert!(streams.contains(&Some([2; 32])), "{d:?}");
        assert!(s.is_damaged(&[1; 32]));
        assert!(s.is_damaged(&[2; 32]));
        assert!(!s.is_damaged(&[3; 32]));
        assert!(s.store(&[2; 32], at(300)).is_err());
        s.reset(&[2; 32]).unwrap();
        s.store(&[2; 32], at(300)).unwrap();
    }

    #[test]
    fn a_stored_key_with_a_wrong_format_is_refused() {
        let t = TempDir::new("store-badkey");
        let dir = t.0.join("store");
        {
            let (s, _) = HubStore::open(&dir, &disk()).unwrap();
            s.raw_for_tests()
                .insert_raw_for_tests(TIMESTAMPS, &[1u8; 33], &[0u8; 60])
                .unwrap();
        }
        let (s, d) = HubStore::open(&dir, &disk()).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].stream, None);
        assert!(d[0].why.contains("33 bytes"), "{}", d[0].why);
        assert_eq!(s.damaged().count(), 0);
    }

    #[test]
    fn another_disk_key_reads_no_timestamp() {
        let t = TempDir::new("store-otherkey");
        let dir = t.0.join("store");
        {
            let (mut s, _) = HubStore::open(&dir, &disk()).unwrap();
            s.store(&[1; 32], at(100)).unwrap();
        }
        let (s, d) = HubStore::open(&dir, &Secret::from_bytes([8; 32])).unwrap();
        assert_eq!(d.len(), 1);
        assert!(s.is_damaged(&[1; 32]));
    }
}
