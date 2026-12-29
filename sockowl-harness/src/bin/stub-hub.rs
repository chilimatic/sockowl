//! A stub hub for the relay tests (S17), until the minimal hub (S18).
//!
//! `stub-hub KEYFILE MEMBER DIR ADDR`: accepts Noise sessions of the one
//! member key MEMBER (64 hex digits) on ADDR, port 7466, with the hub's
//! Noise key file KEYFILE. It reads each session as the minimal hub will:
//! the hello first and once, then `HostToHub` of the negotiated version,
//! one update budget per session, the snapshot updates applied. It sends
//! its own hello and heartbeats, nothing else.
//!
//! On `DIR/hub.sock` it answers any line with its counters as one JSON
//! line (the harness reads it with `Harness::reach`).

use std::{
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    os::unix::net::UnixListener,
    path::Path,
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail};
use sockowl_fleet::{KeyKind, host::FLEET_PORT, keyfile};
use sockowl_proto::{
    Versioned,
    delta::{Decoder, DeltaError},
    hello::{self, HOST_SESSION, HelloV1, SUPPORTED},
    net::{self, HostToHubV1, HubToHostV1, UpdateBudget},
};
use sockowl_transport::{
    Channel, MemoryTimestampStore, Responder, Settings, StaticKey, StreamReader, Tai64N, frame,
};

#[derive(Default)]
struct Status {
    sessions: u64,
    open: u64,
    hellos: u64,
    updates: u64,
    full: u64,
    logs: u64,
    problems: Vec<String>,
    closed: Vec<String>,
}

type Shared<T> = Arc<Mutex<T>>;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [key, member, dir, addr] = &args[..] else {
        bail!("usage: stub-hub KEYFILE MEMBER DIR ADDR");
    };
    let secret = keyfile::read_plain(Path::new(key), KeyKind::Noise)?;
    let responder = Arc::new(Responder::new(StaticKey::new(secret)?));
    let member = unhex(member).context("MEMBER: 64 hex digits")?;
    let status: Shared<Status> = Arc::default();
    let store: Shared<MemoryTimestampStore> = Arc::default();
    let ip: IpAddr = addr.parse()?;
    let listener = TcpListener::bind((ip, FLEET_PORT)).with_context(|| format!("bind {ip}"))?;
    let sock = Path::new(dir).join("hub.sock");
    let _ = std::fs::remove_file(&sock);
    let status_listener = UnixListener::bind(&sock)?;
    let st = status.clone();
    std::thread::spawn(move || {
        for c in status_listener.incoming().flatten() {
            let mut line = String::new();
            let _ = BufReader::new(&c).read_line(&mut line);
            let s = st.lock().unwrap();
            let v = serde_json::json!({
                "Hello": {},
                "sessions": s.sessions,
                "open": s.open,
                "hellos": s.hellos,
                "updates": s.updates,
                "full": s.full,
                "logs": s.logs,
                "problems": s.problems,
                "closed": s.closed,
            });
            let _ = writeln!(&c, "{v}");
        }
    });
    println!("stub-hub: {} on {ip}:{FLEET_PORT}", hex(responder.public()));
    for s in listener.incoming() {
        let Ok(s) = s else { continue };
        let (r, st, store) = (responder.clone(), status.clone(), store.clone());
        std::thread::spawn(move || {
            let why = match session(s, &r, &member, &store, &st) {
                Ok(()) => "ended".to_string(),
                Err(e) => format!("{e:#}"),
            };
            println!("stub-hub: session closed: {why}");
            let mut s = st.lock().unwrap();
            s.closed.push(why);
        });
    }
    Ok(())
}

/// The next stream message, or None when no byte came within the read
/// timeout. `spare` keeps the bytes after a message.
fn next_msg(
    s: &mut TcpStream,
    r: &mut StreamReader,
    spare: &mut Vec<u8>,
) -> anyhow::Result<Option<Vec<u8>>> {
    loop {
        if !spare.is_empty() {
            let (n, m) = r.feed(spare, Instant::now())?;
            spare.drain(..n);
            if m.is_some() {
                return Ok(m);
            }
        }
        let mut buf = [0u8; 64 * 1024];
        match s.read(&mut buf) {
            Ok(0) => bail!("the relay closed the connection"),
            Ok(n) => spare.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                r.check(Instant::now())?;
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn session(
    mut s: TcpStream,
    responder: &Responder,
    member: &[u8; 32],
    store: &Shared<MemoryTimestampStore>,
    status: &Shared<Status>,
) -> anyhow::Result<()> {
    let peer = s.peer_addr()?.ip();
    s.set_read_timeout(Some(std::time::Duration::from_millis(100)))?;
    let mut spare = Vec::new();
    let mut reader = StreamReader::initiation(Instant::now());
    let m1 = loop {
        if let Some(m) = next_msg(&mut s, &mut reader, &mut spare)? {
            break m;
        }
    };
    let incoming = {
        let st = store.lock().unwrap();
        responder.read_initiation(&m1, peer, Instant::now(), Tai64N::now(), &*st)?
    };
    let (m2, session) = {
        let mut st = store.lock().unwrap();
        incoming.accept(&mut *st, Instant::now(), |k| k == member)?
    };
    s.write_all(&frame::prefixed(&m2)?)?;
    let hash = *session.handshake_hash();
    let mut ch = Channel::new(session, Settings::default(), Instant::now())?;
    let mut reader = StreamReader::transport();
    {
        let mut st = status.lock().unwrap();
        st.sessions += 1;
        st.open += 1;
    }
    let mut version = None;
    let mut budget = UpdateBudget::new(Instant::now());
    let mut decoder = Decoder::new();
    let r = (|| -> anyhow::Result<()> {
        loop {
            if let Some(m) = next_msg(&mut s, &mut reader, &mut spare)?
                && let Some(u) = ch.receive(&m, Instant::now())?
            {
                let now = Instant::now();
                let envs = net::read_update(&u)?;
                let mut rest = &envs[..];
                if version.is_none() {
                    let (first, tail) = envs.split_first().context("empty update")?;
                    let h = HelloV1::from_envelope(first, HelloV1::VERSION)
                        .context("the first envelope is no hello")?;
                    let n = hello::negotiate(&SUPPORTED, &HOST_SESSION, &h, &hash)?;
                    version = n.version(HostToHubV1::TYPE);
                    let own = HelloV1::new(&SUPPORTED, &hash, None, unix_ms())
                        .map_err(anyhow::Error::msg)?;
                    ch.queue(&net::write_update(&[own.to_envelope(HelloV1::VERSION)?])?)?;
                    status.lock().unwrap().hellos += 1;
                    rest = tail;
                }
                if !rest.is_empty() {
                    let v = version.context("no version")?;
                    for m in net::host_to_hub(rest, v, &mut budget, now)? {
                        let mut st = status.lock().unwrap();
                        match m {
                            HostToHubV1::Update(up) => match decoder.apply(&up) {
                                Ok(_) => {
                                    st.updates += 1;
                                    st.full += u64::from(up.full);
                                }
                                Err(DeltaError::Gap | DeltaError::NeedFull) => {
                                    let need = HubToHostV1::NeedSnapshot.to_envelope(1)?;
                                    ch.queue(&net::write_update(&[need])?)?;
                                }
                                Err(e) => return Err(e.into()),
                            },
                            HostToHubV1::Log(l) => st.logs += l.len() as u64,
                            HostToHubV1::Problem(p) => st.problems.push(format!("{:?}", p.kind)),
                            _ => {}
                        }
                    }
                }
            }
            for w in ch.poll_send(Instant::now())? {
                s.write_all(&w)?;
            }
        }
    })();
    status.lock().unwrap().open -= 1;
    r
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}
