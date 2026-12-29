//! Memory and time of the delta decoder and encoder for a busy host
//! (step S19): what the hub holds per host session (one `Decoder`) and per
//! host and UI (one `Encoder`). The numbers are in
//! docs/MULTIHOST-IMPLEMENTATION.md ("S19", "As built").
//!
//! `cargo run --release -p sockowl-proto --example delta_memory`
//!
//! A counting allocator gives the bytes in use and their peak, so the
//! numbers do not depend on what the allocator keeps from earlier steps.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use sockowl_proto::delta::{Decoder, Encoder, Settings, Snapshot};

struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes to System; only counters are added.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: as System::alloc.
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            let n = NOW.fetch_add(l.size(), Relaxed) + l.size();
            PEAK.fetch_max(n, Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: as System::dealloc.
        unsafe { System.dealloc(p, l) };
        NOW.fetch_sub(l.size(), Relaxed);
    }
}

#[global_allocator]
static A: Counting = Counting;

fn mib(b: usize) -> f64 {
    b as f64 / 1_048_576.0
}

/// Runs `f`; gives its result, its time, the peak of new bytes during it
/// and the new bytes still in use after it.
fn measure<T>(f: impl FnOnce() -> T) -> (T, Duration, usize, usize) {
    let before = NOW.load(Relaxed);
    PEAK.store(before, Relaxed);
    let t = Instant::now();
    let r = f();
    let el = t.elapsed();
    let peak = PEAK.load(Relaxed) - before;
    (r, el, peak, NOW.load(Relaxed).saturating_sub(before))
}

/// The golden sample with every field, with `n` flows that differ in
/// port and counters.
fn busy(n: usize) -> Snapshot {
    let line = include_str!("../testdata/sockowl/local/snapshot/v4.jsonl")
        .lines()
        .next()
        .unwrap();
    let mut s: Snapshot = serde_json::from_str(line).unwrap();
    let f = s.collector.flows[0].clone();
    s.collector.flows = (0..n)
        .map(|i| {
            let mut f = f.clone();
            f.key.local_port = i as u16;
            f.local.set_port(i as u16);
            f.total.tx_bytes = i as u64;
            f.tx_rate = i as f64 * 0.5;
            f
        })
        .collect();
    s
}

/// A third of the flows change their rates, one goes and one comes.
fn step(s: &mut Snapshot, k: u64) {
    for (i, f) in s.collector.flows.iter_mut().enumerate() {
        if i as u64 % 3 == k % 3 {
            f.rx_rate += 1.0;
            f.total.rx_bytes = f.total.rx_bytes.wrapping_add(k);
        }
    }
    let mut f = s.collector.flows.remove(0);
    f.key.remote_port = k as u16;
    s.collector.flows.push(f);
}

fn main() {
    let every = || Settings {
        traffic_every: Duration::ZERO,
    };
    let now = Instant::now();
    // The most flows that still encode: the encoder checks the limits of
    // one update and of the receiver's tree.
    let mut n = 40_000;
    while let Err(e) = Encoder::new(every()).unwrap().encode(&busy(n), 0, now) {
        assert!(n > 1000, "{e}");
        n -= n / 50;
    }
    println!("largest snapshot that encodes: {n} flows");

    for flows in [100, 1_000, 5_000, n] {
        let mut s = busy(flows);
        let (mut e, ..) = measure(|| Encoder::new(every()).unwrap());
        let (u, enc_full, enc_peak, enc_kept) = measure(|| e.encode(&s, 0, now).unwrap());
        let mut d = Decoder::new();
        let (snap, dec_full, dec_peak, dec_kept) = measure(|| d.apply(&u).unwrap());
        drop(snap);
        drop(u);
        step(&mut s, 1);
        let (u, enc_delta, ..) = measure(|| e.encode(&s, 0, now).unwrap());
        let (snap, dec_delta, dec_delta_peak, _) = measure(|| d.apply(&u).unwrap());
        drop(snap);
        println!(
            "{flows:>6} flows: encoder full {:.1} ms (peak {:.1} MiB), delta {:.1} ms, keeps {:.1} MiB; \
             decoder full {:.1} ms (peak {:.1} MiB), delta {:.1} ms (peak {:.1} MiB), keeps {:.1} MiB",
            enc_full.as_secs_f64() * 1e3,
            mib(enc_peak),
            enc_delta.as_secs_f64() * 1e3,
            mib(enc_kept),
            dec_full.as_secs_f64() * 1e3,
            mib(dec_peak),
            dec_delta.as_secs_f64() * 1e3,
            mib(dec_delta_peak),
            mib(dec_kept),
        );
    }
}
