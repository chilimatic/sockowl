//! The hub session of `sockowl fleet write` (step S24) and `sockowl fleet
//! beacon` (S25): a small UI session that sends one signed write and
//! waits for the host's signed answer, or sends head beacons. A stop-gap:
//! the UI client of S38 replaces this module.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use sockowl_fleet::ack::{self, Reply};
use sockowl_fleet::chain::Chain;
use sockowl_fleet::host::FLEET_PORT;
use sockowl_fleet::keyfile;
use sockowl_fleet::keys::USER_NOISE_KEY;
use sockowl_fleet::KeyKind;
use sockowl_proto::Versioned as _;
use sockowl_proto::event::ActorId;
use sockowl_proto::hello::{HelloV1, SUPPORTED};
use sockowl_proto::net::{self, HubToUiV1, NetEnvelopeV1, UiToHubV1};
use sockowl_transport::frame;
use sockowl_transport::handshake::HANDSHAKE_TIMEOUT;
use sockowl_transport::{Channel, FileTimestampStore, Initiator, Settings, StaticKey, StreamReader, Tai64N};

/// Longest wait for the host's answer. A write waits at the hub up to 5
/// minutes for its host; the answer comes in the snapshot after that.
const ANSWER_WAIT: Duration = Duration::from_secs(30);

/// Longest wait for a queued beacon to be sent (the channel sends at its
/// steady rate).
const SENT_WAIT: Duration = Duration::from_secs(10);

/// The file of the last sent handshake timestamps, in the key directory.
const TIMESTAMPS: &str = "hub-timestamps";

/// Sends `write` (a signed write for `host`) to the hub of `chain` (the
/// manifest at the write's head) with the Noise key in `dir`, and returns
/// the answer of `host` to this write, checked against `chain`.
pub(crate) fn send(dir: &Path, chain: &Chain, host: &ActorId, write: &[u8]) -> anyhow::Result<Reply> {
    let (addrs, hub) = hub_of(chain)?;
    send_via(dir, chain, &addrs, &hub, host, write)
}

/// The addresses and the Noise key of the hub of `chain`.
fn hub_of(chain: &Chain) -> anyhow::Result<(Vec<SocketAddr>, [u8; 32])> {
    let Some(hub) = chain.state().hub() else {
        bail!("the manifest names no hub");
    };
    Ok((hub.addrs.iter().map(|a| SocketAddr::new(a.0, FLEET_PORT)).collect(), hub.noise.0))
}

/// Sends head beacons to the hub of `chain` with the Noise key in `dir`:
/// one, or with `repeat` one every `every` on the same session until an
/// error. `next` signs the next beacon.
pub(crate) fn beacons(dir: &Path, chain: &Chain, next: impl FnMut() -> anyhow::Result<Vec<u8>>, repeat: bool, every: Duration) -> anyhow::Result<()> {
    let (addrs, hub) = hub_of(chain)?;
    beacons_via(dir, &addrs, &hub, next, repeat, every)
}

/// [`beacons`] to the hub with Noise key `hub` at `addrs`, every `every`.
fn beacons_via(dir: &Path, addrs: &[SocketAddr], hub: &[u8; 32], mut next: impl FnMut() -> anyhow::Result<Vec<u8>>, repeat: bool, every: Duration) -> anyhow::Result<()> {
    let (mut link, hello) = open(dir, addrs, hub)?;
    let mut hello = Some(hello);
    loop {
        let b = UiToHubV1::Beacon(sockowl_proto::cbor::Bytes(next()?)).to_envelope(UiToHubV1::VERSION)?;
        let envs: Vec<NetEnvelopeV1> = hello.take().into_iter().chain([b]).collect();
        link.ch.queue(&net::write_update(&envs)?)?;
        // The session goes on meanwhile; what the hub sends is skipped.
        let t0 = Instant::now();
        while link.ch.queued() > 0 {
            if t0.elapsed() > SENT_WAIT {
                bail!("the beacon was not sent within {} s", SENT_WAIT.as_secs());
            }
            link.next()?;
        }
        if !repeat {
            return Ok(());
        }
        while t0.elapsed() < every {
            link.next()?;
        }
    }
}

/// A session with the hub with Noise key `hub`, the first of `addrs`
/// that answers, and the hello that goes first in its first update.
fn open(dir: &Path, addrs: &[SocketAddr], hub: &[u8; 32]) -> anyhow::Result<(Link, NetEnvelopeV1)> {
    let key = StaticKey::new(keyfile::read_plain(&dir.join(USER_NOISE_KEY), KeyKind::Noise)?)?;
    let mut store = FileTimestampStore::new(dir.join(TIMESTAMPS));
    let mut errs = Vec::new();
    let mut link = None;
    for &addr in addrs {
        match dial(addr, hub, &key, &mut store) {
            Ok(l) => {
                link = Some(l);
                break;
            }
            Err(e) => errs.push(format!("{addr}: {e}")),
        }
    }
    let Some(link) = link else {
        bail!("no hub session: {}", errs.join("; "));
    };
    let hash = *link.ch.session().handshake_hash();
    let hello = HelloV1::new(&SUPPORTED, &hash, None, wall_ms()?).map_err(anyhow::Error::msg)?.to_envelope(HelloV1::VERSION)?;
    Ok((link, hello))
}

/// [`send`] to the hub with Noise key `hub` at `addrs`, in order.
fn send_via(dir: &Path, chain: &Chain, addrs: &[SocketAddr], hub: &[u8; 32], host: &ActorId, write: &[u8]) -> anyhow::Result<Reply> {
    let (mut link, hello) = open(dir, addrs, hub)?;
    let w = UiToHubV1::Write(sockowl_proto::cbor::Bytes(write.to_vec())).to_envelope(UiToHubV1::VERSION)?;
    link.ch.queue(&net::write_update(&[hello, w])?)?;
    let want = ack::write_ref(write).context("not a signed write")?;
    let t0 = Instant::now();
    while t0.elapsed() < ANSWER_WAIT {
        for e in link.next()? {
            let bytes = match HubToUiV1::from_envelope(&e, HubToUiV1::VERSION) {
                Ok(HubToUiV1::Ack { ack, .. }) => ack.0,
                Ok(HubToUiV1::Conflict { conflict, .. }) => conflict.0,
                _ => continue,
            };
            // An answer to another write is not this command's: skipped.
            match ack::reply_ref(&bytes) {
                Some((_, by, w)) if (by.clone(), w) == want => {}
                _ => continue,
            }
            // The answer to this write must come from `host`, signed with
            // its key in the manifest at the write's head.
            let r = ack::verify_reply(chain.state(), Some(host), &bytes).map_err(|e| anyhow::anyhow!("answer of {}: {e}", host.as_str()))?;
            return Ok(r);
        }
    }
    bail!("no answer within {} s: the host may be offline; the write waits at the hub for up to 5 minutes", ANSWER_WAIT.as_secs())
}

fn wall_ms() -> anyhow::Result<u64> {
    let d = sockowl_fleet::clock::now().duration_since(std::time::UNIX_EPOCH).context("clock before 1970")?;
    u64::try_from(d.as_millis()).context("clock out of range")
}

/// One hub session after the handshake.
struct Link {
    s: TcpStream,
    ch: Channel,
    reader: StreamReader,
    spare: Vec<u8>,
}

impl Link {
    /// Sends what the channel has due, then reads for at most 100 ms: the
    /// messages of the next update, if one came.
    fn next(&mut self) -> anyhow::Result<Vec<NetEnvelopeV1>> {
        for w in self.ch.poll_send(Instant::now())? {
            self.s.write_all(&w)?;
        }
        let mut msg = None;
        if !self.spare.is_empty() {
            let (n, m) = self.reader.feed(&self.spare, Instant::now())?;
            self.spare.drain(..n);
            msg = m;
        }
        if msg.is_none() {
            let mut buf = [0u8; 64 * 1024];
            match self.s.read(&mut buf) {
                Ok(0) => bail!("the hub closed the session"),
                Ok(n) => {
                    let (used, m) = self.reader.feed(&buf[..n], Instant::now())?;
                    self.spare.extend_from_slice(&buf[used..n]);
                    msg = m;
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => self.reader.check(Instant::now())?,
                Err(e) => return Err(e.into()),
            }
        }
        match msg.map(|m| self.ch.receive(&m, Instant::now())).transpose()?.flatten() {
            Some(u) => Ok(net::read_update(&u)?),
            None => Ok(Vec::new()),
        }
    }
}

/// TCP connect and the Noise handshake. Before message 2 has proved the
/// hub's key, only the bytes of message 2 are read.
fn dial(addr: SocketAddr, hub: &[u8; 32], key: &StaticKey, store: &mut FileTimestampStore) -> anyhow::Result<Link> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    let (init, m1) = Initiator::start(key, hub, store, Tai64N::now(), Instant::now())?;
    let sent = Instant::now();
    s.write_all(&frame::prefixed(&m1)?)?;
    s.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let mut reader = StreamReader::response(sent);
    let mut buf = [0u8; 4096];
    let (m2, rest) = loop {
        let n = s.read(&mut buf)?;
        if n == 0 {
            bail!("closed before message 2");
        }
        let (used, msg) = reader.feed(&buf[..n], Instant::now())?;
        if let Some(m) = msg {
            break (m, buf[used..n].to_vec());
        }
    };
    let session = init.finish(&m2, Instant::now())?;
    s.set_read_timeout(Some(Duration::from_millis(100)))?;
    let ch = Channel::new(session, Settings::default(), Instant::now())?;
    Ok(Link { s, ch, reader: StreamReader::transport(), spare: rest })
}

#[cfg(test)]
#[path = "fleet_send/tests.rs"]
mod tests;
