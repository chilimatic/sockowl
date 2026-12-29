//! The host ledger reader that `sockowld` (root) runs on each value of
//! its ledger store after the tag check: the envelope, the type and
//! version check, the signature with the key of the stream's host, the
//! entry body and the fold from an empty rule set, and the diff the
//! writer makes from the result.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use sockowl_fleet::sign::{self, Context, PublicKey};
use sockowl_fleet::{KeyKind, Secret, SecretKey};
use sockowl_proto::event::ActorId;
use sockowl_proto::ledger::{self, Entry, LedgerFold};
use sockowl_proto::{Event, Hash};

fn key() -> &'static PublicKey {
    static K: OnceLock<PublicKey> = OnceLock::new();
    K.get_or_init(|| {
        SecretKey::new(KeyKind::Host, &Secret::from_bytes([0x07; 32]))
            .unwrap()
            .public()
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(ev) = Event::decode(data.to_vec()) else {
        return;
    };
    let env = ev.envelope();
    if !ledger::known(&env.kind, env.version) {
        return;
    }
    let host = ActorId::new("web1").unwrap();
    let _ = sign::verify_actor_event(key(), Context::Ledger, &Hash([0x5a; 32]), &host, &ev);
    let Ok(entry) = Entry::decode(&env.kind, env.version, &env.body.0) else {
        return;
    };
    let mut fold = LedgerFold::default();
    if fold.apply(&entry).is_ok() {
        let _ = fold.revision();
        if let Some(change) = ledger::diff(&LedgerFold::default().set, &fold.set) {
            let _ = LedgerFold::default().after(entry.class, &change);
        }
    }
    let _ = entry.encode();
});
