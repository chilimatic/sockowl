//! Message 1 of the Noise handshake, for the replay test of phase 1.
//!
//! - `noise-probe send KEYFILE HUB_KEY ADDR:PORT OUT`: a handshake with
//!   the key in KEYFILE (a plain key file) to the hub key (64 hex digits);
//!   writes the sent message 1 (with its length prefix) to OUT. Exit code
//!   0 if message 2 came.
//! - `noise-probe replay IN ADDR:PORT`: sends the bytes of IN again. Exit
//!   code 0 if no message 2 came within the handshake timeout (refused),
//!   1 if one came.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    process::ExitCode,
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use sockowl_fleet::{KeyKind, keyfile};
use sockowl_transport::{
    Initiator, MemoryTimestampStore, StaticKey, StreamReader, Tai64N, frame,
    handshake::HANDSHAKE_TIMEOUT,
};

/// Message 2 from `s`, or None if the hub closed or said nothing in time.
fn message2(s: &mut TcpStream, sent: Instant) -> anyhow::Result<Option<Vec<u8>>> {
    s.set_read_timeout(Some(HANDSHAKE_TIMEOUT + Duration::from_secs(1)))?;
    let mut reader = StreamReader::response(sent);
    let mut buf = [0u8; 512];
    loop {
        let n = match s.read(&mut buf) {
            Ok(0) | Err(_) => return Ok(None),
            Ok(n) => n,
        };
        let (_, msg) = reader
            .feed(&buf[..n], Instant::now())
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Some(m) = msg {
            return Ok(Some(m));
        }
    }
}

fn hub_key(hex: &str) -> anyhow::Result<[u8; 32]> {
    let mut k = [0u8; 32];
    if hex.len() != 64 {
        bail!("hub key: 64 hex digits");
    }
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).context("hub key")?;
    }
    Ok(k)
}

fn main() -> anyhow::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = "usage: noise-probe send KEYFILE HUB_KEY ADDR:PORT OUT | replay IN ADDR:PORT";
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["send", keyfile_path, hub, addr, out] => {
            let secret = keyfile::read_plain(Path::new(keyfile_path), KeyKind::Noise)?;
            let key = StaticKey::new(secret).map_err(|e| anyhow::anyhow!("{e}"))?;
            let hub = hub_key(hub)?;
            let (init, m1) = Initiator::start(
                &key,
                &hub,
                &mut MemoryTimestampStore::default(),
                Tai64N::now(),
                Instant::now(),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            let m1 = frame::prefixed(&m1).map_err(|e| anyhow::anyhow!("{e}"))?;
            std::fs::write(out, &m1)?;
            let mut s = TcpStream::connect(addr.parse::<SocketAddr>()?)?;
            s.write_all(&m1)?;
            let ok = match message2(&mut s, Instant::now())? {
                Some(m2) => init.finish(&m2, Instant::now()).is_ok(),
                None => false,
            };
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        ["replay", input, addr] => {
            let m1 = std::fs::read(input)?;
            let mut s = TcpStream::connect(addr.parse::<SocketAddr>()?)?;
            s.write_all(&m1)?;
            let answered = message2(&mut s, Instant::now())?.is_some();
            Ok(if answered {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        _ => bail!("{usage}"),
    }
}
