//! A UDP echo for the harness tests, so that they need no `ping`.
//!
//! - `udp-echo serve ADDR:PORT`: sends each datagram back.
//! - `udp-echo probe ADDR:PORT [TRIES]`: sends a datagram, waits 1 s for
//!   the echo, up to TRIES times (default 3). Exit code 0 on an echo, 1
//!   without.

use std::{net::UdpSocket, process::ExitCode, time::Duration};

fn main() -> anyhow::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = "usage: udp-echo serve ADDR:PORT | probe ADDR:PORT [TRIES]";
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve", addr] => {
            let s = UdpSocket::bind(addr)?;
            let mut buf = [0u8; 1500];
            loop {
                let (n, from) = s.recv_from(&mut buf)?;
                let _ = s.send_to(&buf[..n], from);
            }
        }
        ["probe", addr, ref rest @ ..] if rest.len() <= 1 => {
            let tries: u32 = rest.first().map_or(Ok(3), |t| t.parse())?;
            let s = UdpSocket::bind("0.0.0.0:0")?;
            s.set_read_timeout(Some(Duration::from_secs(1)))?;
            let mut buf = [0u8; 64];
            for i in 0..tries {
                let msg = format!("probe {} {i}", std::process::id());
                s.send_to(msg.as_bytes(), addr)?;
                // Skip late echoes of an earlier try.
                while let Ok(n) = s.recv(&mut buf) {
                    if &buf[..n] == msg.as_bytes() {
                        return Ok(ExitCode::SUCCESS);
                    }
                }
            }
            Ok(ExitCode::FAILURE)
        }
        _ => anyhow::bail!(usage),
    }
}
