//! The Capture tab on wire types: the packets of the running or last
//! capture, newest first, with the display filter, the detail of one
//! packet, its TCP stream, the `.pcap` save, and the requests
//! `StartCapture` and `StopCapture`.
//!
//! The reference is the terminal UI: `Capture` in `sockowl/src/capture.rs`,
//! `draw_capture` in `sockowl/src/ui/capture.rs`, and `target_for`,
//! `stream_view` and the capture actions in `sockowl/src/client.rs`. The
//! packets stay in the reader's ring (`State::packets`, at most
//! [`state::PACKETS`](crate::state::PACKETS)); the table is a
//! [`logs::Table`] over that ring, so a row is built once per packet and
//! the selection never moves to another packet. Packet bytes come from
//! the network: every text goes through [`rawstr::display`], every size is
//! bounded ([`MAX_FRAME`], [`STREAM_CHARS`], [`STREAM_LINES`]). Nothing
//! here knows Slint.

use std::{
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use sockowl_proto::{
    RawStr,
    local::{
        CaptureInfo, FlowKey, Names, RawPacket, Target,
        current::{Request, Snapshot},
    },
    rawstr,
};

use crate::{
    conns,
    decode::{Summary, decode, hexdump},
    logs::{Line, utc},
    packet::{Captured, create_pcap, write_pcap},
    pfilter::{Fields, Filter, fields},
    procs::{IfaceRow, ProcRow},
    state::Ring,
    stream::{self, Piece},
};

pub use crate::packet::MAX_FRAME;

/// Most characters of a TCP stream the window shows; the `.pcap` file
/// has all of it.
pub const STREAM_CHARS: usize = 64 * 1024;
/// Most lines of a TCP stream the window shows.
pub const STREAM_LINES: usize = 2_000;

/// One packet of the table. Text fields come from the decoder, which
/// cleans DNS names; the screen gets [`rawstr::display`] of them
/// ([`PacketRow::cells`]).
#[derive(Debug, Clone, PartialEq)]
pub struct PacketRow {
    /// The packet's number in the ring: its identity.
    pub n: u64,
    pub time: SystemTime,
    pub egress: bool,
    pub ifindex: u32,
    /// Length on the wire.
    pub orig_len: u32,
    pub summary: Summary,
    /// What the display filter tests.
    pub fields: Fields,
}

impl Line for PacketRow {
    type Entry = RawPacket;
    /// None: no display filter, every packet shows.
    type Filter = Option<Filter>;

    fn new(n: u64, p: &RawPacket) -> Self {
        let data = &p.data.0[..p.data.0.len().min(MAX_FRAME)];
        PacketRow {
            n,
            time: p.time,
            egress: p.egress,
            ifindex: p.ifindex,
            orig_len: p.orig_len,
            summary: decode(data).summary,
            fields: fields(data),
        }
    }

    fn n(&self) -> u64 {
        self.n
    }

    fn matches(&self, f: &Option<Filter>) -> bool {
        f.as_ref().is_none_or(|f| f.matches(&self.fields))
    }
}

/// The cells of a packet, in column order, for the screen.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PacketCells {
    pub no: String,
    pub time: String,
    pub dir: String,
    pub iface: String,
    pub src: String,
    pub dst: String,
    pub proto: String,
    pub len: String,
    pub info: String,
    pub egress: bool,
}

/// The number of the packet before the first one of this capture in the
/// ring: the No. column counts from it, as the terminal UI's "No." counts
/// from the capture's start. Constant while the ring holds one capture.
pub fn base(ring: &Ring<RawPacket>) -> u64 {
    ring.pushed - ring.items.len() as u64 - ring.dropped
}

/// The name of an interface (`shown()` form), "ifN" without one.
pub fn iface_name(names: &Names, ifindex: u32) -> String {
    names
        .0
        .get(&ifindex)
        .map_or_else(|| format!("if{ifindex}"), |(n, _)| n.shown())
}

/// "10:00:00.123": the time of day in UTC with milliseconds.
fn clock(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let full = utc(d.as_secs());
    format!(
        "{}.{:03}",
        full.split_once(' ').map_or(full.as_str(), |(_, t)| t),
        d.subsec_millis()
    )
}

impl PacketRow {
    /// Every text cell through `display()`. `base` is [`base`] of the
    /// ring, `names` the interfaces of the newest snapshot.
    pub fn cells(&self, base: u64, names: &Names) -> PacketCells {
        let d = |s: &str| rawstr::display(s);
        let s = &self.summary;
        PacketCells {
            no: (self.n - base.min(self.n) + 1).to_string(),
            time: clock(self.time),
            dir: if self.egress { "↑" } else { "↓" }.into(),
            iface: d(&iface_name(names, self.ifindex)),
            src: d(&s.src),
            dst: d(&s.dst),
            proto: d(&s.proto),
            len: self.orig_len.to_string(),
            info: d(&s.info),
            egress: self.egress,
        }
    }
}

/// The ring entry numbered `n`, while the ring holds it.
fn entry(ring: &Ring<RawPacket>, n: u64) -> Option<&RawPacket> {
    let first = ring.pushed - ring.items.len() as u64;
    ring.items.get(usize::try_from(n.checked_sub(first)?).ok()?)
}

/// The detail of one packet: the decoded headers and the bytes.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Detail {
    /// One line per header field, each through `display()`.
    pub decoded: String,
    /// The hex dump: offset, 16 bytes, ASCII (only printable ASCII).
    pub bytes: String,
    /// A TCP segment: "Follow TCP stream" works.
    pub tcp: bool,
}

/// The detail of the packet numbered `n`, as the terminal UI's detail
/// pane; None when the ring no longer holds it.
pub fn detail(ring: &Ring<RawPacket>, n: u64, names: &Names) -> Option<Detail> {
    let p = Captured::from_wire(entry(ring, n)?);
    let mut lines = vec![format!(
        "{}  {}  {} bytes on wire, {} captured  {} UTC",
        if p.egress { "egress" } else { "ingress" },
        rawstr::display(&iface_name(names, p.ifindex)),
        p.orig_len,
        p.data.len(),
        utc(p
            .time
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs())
    )];
    lines.extend(p.decoded.lines.iter().map(|l| rawstr::display(l)));
    Some(Detail {
        decoded: lines.join("\n"),
        bytes: hexdump(&p.data).join("\n"),
        tcp: p.fields.proto == sockowl_common::IPPROTO_TCP,
    })
}

/// "interface eth0", "process curl (4242)", "connection tcp ...", as
/// `Target::label` of the terminal UI, through `display()`.
pub fn target_label(t: &Target) -> String {
    rawstr::display(&match t {
        Target::Interface { name, .. } => format!("interface {}", name.shown()),
        Target::Process { pid, comm, .. } => format!("process {} ({pid})", comm.shown()),
        Target::Connection { label, .. } => format!("connection {}", label.shown()),
    })
}

/// The line above the table: what is captured, whether it runs, and the
/// counts, as the terminal UI's info line.
pub fn header(info: Option<&CaptureInfo>, ring: &Ring<RawPacket>) -> String {
    let Some(info) = info else {
        return "No capture. Select a row in Connections, Processes or Interfaces and click \
                Capture packets. Process and connection captures start with the flows known \
                at that moment; new flows of a process join within about a second."
            .into();
    };
    let state = if info.running { "capturing" } else { "stopped" };
    let mut s = format!(
        "{state} {}   kept {}  received {}  ring drops {}",
        target_label(&info.target),
        ring.items.len(),
        ring.items.len() as u64 + ring.dropped,
        info.dropped
    );
    if ring.dropped > 0 {
        s.push_str(&format!(
            "   {} older packets dropped (the window keeps {})",
            ring.dropped,
            crate::state::PACKETS
        ));
    }
    s
}

/// The display filter of the text in the filter field: None for an empty
/// text, the parse error for a bad one.
pub fn parse_filter(text: &str) -> Result<Option<Filter>, String> {
    if text.trim().is_empty() {
        return Ok(None);
    }
    Filter::parse(text).map(Some)
}

/// `StopCapture` of the capture the window showed, by its id: the newest
/// snapshot's capture must be the same one and still run. sockowld stops
/// it only if that id still runs, so a capture another client started
/// since is never stopped by this click.
pub fn stop(shown: Option<u64>, newest: Option<&CaptureInfo>) -> Result<Request, String> {
    match (shown, newest) {
        (Some(id), Some(c)) if c.id == id && c.running => Ok(Request::StopCapture { id }),
        (Some(id), Some(c)) if c.id == id => Err("the capture already stopped".into()),
        (Some(_), Some(_)) => {
            Err("another capture started since the window showed this one: nothing sent".into())
        }
        _ => Err("no capture running".into()),
    }
}

/// The flows of `pid` in the snapshot whose owner runs the exact path
/// `exe`: what sockowld captures for a process at the start
/// (`process_flows` in `sockowl/src/monitor/capturing.rs`). The flows
/// carry no path: the snapshot's path of the pid stands for every flow
/// of it whose details are known (sockowld sends none for a pid whose
/// flows name different files).
pub fn flows_of<'a>(s: &'a Snapshot, pid: u32, exe: &RawStr) -> Vec<&'a FlowKey> {
    if s.exe_paths.get(&pid) != Some(exe) {
        return Vec::new();
    }
    s.collector
        .flows
        .iter()
        .filter(|f| {
            f.owner
                .as_ref()
                .is_some_and(|o| o.pid == pid && o.details.is_some())
        })
        .map(|f| &f.key)
        .collect()
}

/// The capture a start replaces: `shown`, the running capture the window
/// showed (None: none). The newest snapshot must still have that one
/// running, else nothing is sent: a capture another client started after
/// the window showed its state is never ended. sockowld checks the same
/// again (`replace`).
fn replaces(s: &Snapshot, shown: Option<u64>) -> Result<Option<u64>, String> {
    let newest = s.capture.as_ref().filter(|c| c.running).map(|c| c.id);
    if newest != shown {
        return Err(
            "another capture started or stopped since the window showed the capture state: nothing sent".into(),
        );
    }
    Ok(shown)
}

/// `shown` of each start is the running capture the window showed (see
/// [`replaces`]).
///
/// `StartCapture` of an interface row (the terminal UI's Enter in
/// Interfaces). sockowld captures by the index; the newest snapshot must
/// still name the index as the row did, so a renamed or replaced
/// interface sends nothing.
pub fn iface_target(r: &IfaceRow, s: &Snapshot, shown: Option<u64>) -> Result<Request, String> {
    if !s.collector.ifaces.contains_key(&r.index) || iface_name(&s.names, r.index) != r.name {
        return Err(format!(
            "interface {} changed since the window showed it: nothing sent",
            r.name
        ));
    }
    Ok(Request::StartCapture {
        target: Target::Interface {
            index: r.index,
            name: r.name.as_str().into(),
        },
        replace: replaces(s, shown)?,
    })
}

/// `StartCapture` of a process row (Enter in Processes). sockowld
/// captures the flows whose owner has the pid and runs the exact exe
/// path of the request, and new ones as they come (`process_flows`). A
/// pid can be reused: the newest snapshot must still give the pid the
/// row's exact path ([`crate::procs::exe_path`]); sockowld checks it again
/// at the start and drops flows of another program under the pid.
///
/// The program is the exe from `/proc/<pid>/exe`, never the label: the
/// kernel records the name of the thread that opened a socket, so one
/// program has flows with many labels ("firefox", "DNS Resolver #3"). A
/// process without an exact path (unknown exe, a path that is not UTF-8
/// or has a control character) is not sent: capture its connections.
pub fn process_target(r: &ProcRow, s: &Snapshot, shown: Option<u64>) -> Result<Request, String> {
    let pid: u32 = r
        .pid
        .parse()
        .map_err(|_| "owner unknown: capture its connections instead".to_string())?;
    let Some(exe) = r.path.as_ref() else {
        return Err(format!(
            "no exact program path for pid {pid}: capture its connections instead"
        ));
    };
    if !s
        .collector
        .flows
        .iter()
        .any(|f| f.owner.as_ref().is_some_and(|o| o.pid == pid))
    {
        return Err(format!("pid {pid} has no flows now: nothing sent"));
    }
    if crate::procs::exe_path(s, pid) != Some(exe) {
        return Err(format!(
            "pid {pid} now belongs to another program: nothing sent"
        ));
    }
    Ok(Request::StartCapture {
        target: Target::Process {
            pid,
            comm: r.process.as_str().into(),
            exe: exe.clone(),
        },
        replace: replaces(s, shown)?,
    })
}

/// `StartCapture` of a connection row (Enter in Connections). sockowld
/// captures this one flow key; the newest snapshot must still have it.
/// The label names the address, never the hostname (a program or the
/// network chooses that).
pub fn conn_target(r: &conns::Row, s: &Snapshot, shown: Option<u64>) -> Result<Request, String> {
    if !s.collector.flows.iter().any(|f| f.key == r.key) {
        return Err("the connection is gone: nothing sent".into());
    }
    Ok(Request::StartCapture {
        target: Target::Connection {
            key: r.key.clone(),
            label: format!("{} {} → {} on {}", r.proto, r.local, r.remote_addr, r.iface)
                .as_str()
                .into(),
        },
        replace: replaces(s, shown)?,
    })
}

/// Who sent a line of a TCP stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
    /// A note of the window: missing bytes, TLS, a cut.
    Note,
}

/// A TCP stream as the window shows it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct StreamView {
    pub title: String,
    /// Each line through `display()`.
    pub lines: Vec<(Side, String)>,
}

/// The TCP stream of the packet numbered `n`, over every packet in the
/// ring (also the ones the filter hides), as the terminal UI's `S`. At
/// most [`STREAM_CHARS`] characters and [`STREAM_LINES`] lines; a note
/// says when the stream was cut.
pub fn follow(ring: &Ring<RawPacket>, n: u64) -> Result<StreamView, String> {
    let at = entry(ring, n).ok_or("the packet left the window: nothing to follow")?;
    let at = Captured::from_wire(at);
    let packets: Vec<Captured> = ring.items.iter().map(Captured::from_wire).collect();
    let s = stream::follow(&packets, &at).ok_or("the selected packet is not TCP")?;
    let mut lines = Vec::new();
    if stream::looks_like_tls(&s) {
        lines.push((
            Side::Note,
            "TLS: the payload is encrypted; sockowl cannot show it as text.".to_string(),
        ));
    }
    let mut chars = 0;
    let mut cut = false;
    'pieces: for p in &s.pieces {
        match p {
            Piece::Data { client, bytes } => {
                let side = if *client { Side::Client } else { Side::Server };
                for l in stream::text(bytes).split('\n') {
                    // A long line goes on in rows of at most
                    // `MAX_DISPLAY_CHARS`, so `display()` never cuts out
                    // its middle. `text` gives ASCII only: a char is a
                    // byte.
                    let l = l.replace('\t', "    ");
                    let l = l.as_bytes();
                    let mut start = 0;
                    loop {
                        if chars >= STREAM_CHARS || lines.len() >= STREAM_LINES {
                            cut = true;
                            break 'pieces;
                        }
                        let end = l.len().min(start + rawstr::MAX_DISPLAY_CHARS);
                        let end = end.min(start + STREAM_CHARS - chars);
                        chars += end - start + 1;
                        let row = String::from_utf8_lossy(&l[start..end]);
                        lines.push((side, rawstr::display(&row)));
                        start = end;
                        if start >= l.len() {
                            break;
                        }
                    }
                }
            }
            Piece::Missing { client, bytes } => {
                if lines.len() >= STREAM_LINES {
                    cut = true;
                    break;
                }
                let side = if *client { "client" } else { "server" };
                lines.push((
                    Side::Note,
                    format!("[{bytes} bytes from the {side} missing: not captured]"),
                ));
            }
        }
    }
    if cut {
        lines.push((
            Side::Note,
            format!(
                "[cut: the window shows at most {STREAM_CHARS} characters and {STREAM_LINES} \
                 lines; save the .pcap for all of it]"
            ),
        ));
    }
    Ok(StreamView {
        title: format!(
            "TCP stream {} (client, {} bytes) ↔ {} (server, {} bytes)",
            s.client, s.bytes.0, s.server, s.bytes.1
        ),
        lines,
    })
}

/// Where the window saves a capture: the home directory of the user. The
/// window runs as that user; it names the full path in its reply.
pub fn save_dir() -> Result<PathBuf, String> {
    match std::env::var_os("HOME").map(PathBuf::from) {
        Some(h) if h.is_absolute() && h.is_dir() => Ok(h),
        _ => Err("HOME is not set to a directory: not saved".into()),
    }
}

/// Saves the packets of the ring that the filter shows (all of them, also
/// the ones that wait while the list is held) to a new file in `dir`, as
/// the terminal UI's `s`: [`create_pcap`] creates a new file with mode
/// 0600, never overwrites one and follows no symlink. Returns the path and
/// the count.
pub fn save(
    ring: &Ring<RawPacket>,
    filter: Option<&Filter>,
    dir: &Path,
) -> Result<(PathBuf, usize), String> {
    let packets: Vec<Captured> = ring
        .items
        .iter()
        .map(Captured::from_wire)
        .filter(|p| filter.is_none_or(|f| f.matches(&p.fields)))
        .collect();
    if packets.is_empty() {
        return Err("nothing to save".into());
    }
    let (path, file) = create_pcap(dir).map_err(|e| format!("save failed: {e}"))?;
    let mut w = BufWriter::new(file);
    write_pcap(&mut w, &packets)
        .and_then(|()| w.flush())
        .map_err(|e| format!("save to {} failed: {e}", path.display()))?;
    Ok((path, packets.len()))
}

#[cfg(test)]
mod tests;
