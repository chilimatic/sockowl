//! The Hosts tab on wire types: one row per host block, then one per
//! host block list, and the requests `BlockHost`, `RemoveHost` and
//! `ReloadBlocklists`.
//!
//! The reference is the terminal UI: `draw_hosts` in
//! `sockowl/src/ui/rules.rs`, `host_row_ids` in `sockowl/src/app.rs` and
//! the actions `BlockHost`, `RemoveHost` and `ReloadBlocklists` in
//! `sockowl/src/client.rs`. Which entry a request reaches is the daemon's
//! matching (`host_pattern` and `Rules::add_host` in
//! `sockowl/src/rules.rs`, `remove_host` in
//! `sockowl/src/monitor/ruleset.rs`); [`block_state`] and [`Row::remove`]
//! mirror it, and `host_state_matches_the_daemon` in `sockowl` checks
//! the mirror against the daemon. Nothing here knows Slint.

use sockowl_proto::{
    RawStr,
    local::{Rules, current::Request},
    rawstr,
};

use crate::procs::Keyed;

/// Host patterns the daemon keeps at most (`MAX_HOST_BLOCKS`).
pub const MAX_HOST_BLOCKS: usize = 256;

/// Addresses a host row lists; the rest is "+N more".
const SHOWN_ADDRS: usize = 4;

/// A host block or a host block list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Host,
    List,
}

/// Whether `RemoveHost` with the id of a row reaches that row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Remove {
    /// The daemon removes this entry.
    #[default]
    Yes,
    /// Another entry has the same id, and the daemon would remove that one
    /// (a list before a host, the first of each kind).
    Unknown,
}

/// One host block or block list. Text fields hold the `shown()` form; the
/// screen gets [`rawstr::display`] of them ([`Row::cells`],
/// [`Row::detail`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub kind: Kind,
    pub id: u32,
    /// The pattern, or the path of the list.
    pub name: String,
    /// The pattern or path as the snapshot has it, for the check at the
    /// click.
    pub raw: RawStr,
    /// Addresses learned for it.
    pub addrs: u64,
    /// A host: the first addresses, "none seen yet". A list: its names,
    /// or why it was not read.
    pub what: String,
    pub comment: String,
    pub hits: u64,
    /// A list the daemon could not read.
    pub error: bool,
    pub remove: Remove,
    /// Earlier entries of the same kind, id and bytes (0 for the first):
    /// with it the identity is unique, so a selection never lands on
    /// another row.
    pub copy: usize,
}

impl Keyed for Row {
    type Id = (Kind, u32, RawStr, usize);
    fn id(&self) -> Self::Id {
        (self.kind, self.id, self.raw.clone(), self.copy)
    }
}

/// The cells of a row, for the screen. The parts the daemon makes come
/// first: kind, counts; then the pattern or path, the addresses and the
/// comment.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Cells {
    pub kind: String,
    pub addrs: String,
    pub hits: String,
    pub name: String,
    pub what: String,
    pub comment: String,
    /// A list that was not read: yellow, as in the terminal UI (else red).
    pub error: bool,
}

impl Row {
    /// Every text cell through `display()`.
    pub fn cells(&self) -> Cells {
        let d = |s: &str| rawstr::display(s);
        Cells {
            kind: match self.kind {
                Kind::Host => "host".into(),
                Kind::List => "list".into(),
            },
            addrs: self.addrs.to_string(),
            hits: self.hits.to_string(),
            name: d(&self.name),
            what: d(&self.what),
            comment: d(&self.comment),
            error: self.error,
        }
    }

    /// The detail pane: the full texts and what Remove acts on.
    pub fn detail(&self) -> String {
        let d = |s: &str| rawstr::display(s);
        let kind = match self.kind {
            Kind::Host => "host block",
            Kind::List => "block list",
        };
        let mut lines = vec![format!("{kind} {}   id {}", d(&self.name), self.id)];
        lines.push(format!(
            "addresses {}: {}   hits {}",
            self.addrs,
            d(&self.what),
            self.hits
        ));
        if !self.comment.is_empty() {
            lines.push(format!("comment {}", d(&self.comment)));
        }
        lines.push(match (self.remove, self.kind) {
            (Remove::Unknown, _) => format!(
                "Remove: unknown: another entry has id {}; edit the rules file",
                self.id
            ),
            (Remove::Yes, Kind::Host) => format!("Remove acts on: host block {}", d(&self.name)),
            (Remove::Yes, Kind::List) => format!(
                "Remove acts on: block list {} (the file stays)",
                d(&self.name)
            ),
        });
        lines.join("\n")
    }

    /// `RemoveHost` (the terminal UI's `d`), checked against `newest`: the
    /// daemon must reach the entry the window showed. It finds the entry
    /// by id only, so a changed entry (a new profile reuses ids) sends
    /// nothing.
    pub fn remove(&self, newest: &Rules) -> Result<Request, String> {
        let shown = || rawstr::display(&self.name);
        // The same entry in the newest snapshot (kind, id, bytes and copy),
        // and `RemoveHost` reaches it there.
        let now = rows(newest).into_iter().find(|r| r.id() == self.id());
        match now {
            Some(r) if r.remove == Remove::Yes => {}
            Some(_) => {
                return Err(format!(
                    "remove {}: another entry has id {}: nothing sent",
                    shown(),
                    self.id
                ));
            }
            None => {
                return Err(format!(
                    "{} changed since it was shown: nothing sent",
                    shown()
                ));
            }
        }
        if self.remove == Remove::Unknown {
            return Err(format!(
                "remove {}: another entry has id {}: nothing sent",
                shown(),
                self.id
            ));
        }
        Ok(Request::RemoveHost(self.id))
    }
}

/// The entry `RemoveHost(id)` reaches in the daemon: the first list with
/// the id, else the first host block with it.
pub fn target(r: &Rules, id: u32) -> Option<(Kind, &RawStr)> {
    if let Some(l) = r.blocklists.iter().find(|l| l.id == id) {
        return Some((Kind::List, &l.path));
    }
    r.hosts
        .iter()
        .find(|h| h.id == id)
        .map(|h| (Kind::Host, &h.pattern))
}

/// The rows of the snapshot: the host blocks, then the lists, as the
/// terminal UI's `host_row_ids`.
pub fn rows(r: &Rules) -> Vec<Row> {
    let remove = |kind: Kind, raw: &RawStr, id: u32| match target(r, id) {
        Some((k, t)) if k == kind && std::ptr::eq(t, raw) => Remove::Yes,
        _ => Remove::Unknown,
    };
    let hosts = r.hosts.iter().map(|h| {
        let mut addrs: Vec<String> = h
            .addrs
            .iter()
            .take(SHOWN_ADDRS)
            .map(|a| a.to_string())
            .collect();
        if h.addrs.len() > SHOWN_ADDRS {
            addrs.push(format!("+{} more", h.addrs.len() - SHOWN_ADDRS));
        }
        Row {
            kind: Kind::Host,
            id: h.id,
            name: h.pattern.shown(),
            raw: h.pattern.clone(),
            addrs: h.addrs.len() as u64,
            what: if addrs.is_empty() {
                "none seen yet".into()
            } else {
                addrs.join(", ")
            },
            comment: h.comment.shown(),
            hits: h.hits,
            error: false,
            remove: remove(Kind::Host, &h.pattern, h.id),
            copy: 0,
        }
    });
    let lists = r.blocklists.iter().map(|l| Row {
        kind: Kind::List,
        id: l.id,
        name: l.path.shown(),
        raw: l.path.clone(),
        addrs: l.addrs,
        what: if l.error.is_empty() {
            let skipped = if l.skipped > 0 {
                format!(", {} lines skipped", l.skipped)
            } else {
                String::new()
            };
            format!("{} names{skipped}", l.count)
        } else {
            format!("not read: {}", l.error.shown())
        },
        comment: l.comment.shown(),
        hits: l.hits,
        error: !l.error.is_empty(),
        remove: remove(Kind::List, &l.path, l.id),
        copy: 0,
    });
    let mut out: Vec<Row> = hosts.chain(lists).collect();
    for i in 0..out.len() {
        out[i].copy = out[..i]
            .iter()
            .filter(|r| (r.kind, r.id, &r.raw) == (out[i].kind, out[i].id, &out[i].raw))
            .count();
    }
    out
}

/// `host_pattern` of the daemon: the normal form of a pattern (trimmed,
/// lower case, no final dot), or why it is not a hostname or `*.domain`.
pub fn host_pattern(p: &str) -> Result<String, String> {
    let p = p.trim().trim_end_matches('.').to_ascii_lowercase();
    let base = p.strip_prefix("*.").unwrap_or(&p);
    let ok_label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if base.is_empty() || base.len() > 253 || !base.split('.').all(ok_label) {
        return Err(format!("host {p:?}: not a hostname or *.domain"));
    }
    Ok(p)
}

/// What Block does with the typed text.
#[derive(Debug, Clone, PartialEq)]
pub enum BlockState {
    /// The daemon adds this pattern (the normal form).
    Block(String),
    /// Nothing the daemon would add: why.
    Refused(String),
}

/// The state of Block for typed `text` against `rules`, as the daemon's
/// `Rules::add_host` decides it for the pattern the request carries (the
/// `shown()` form of the text): not a hostname, already blocked (the same
/// normal form), the limit reached.
pub fn block_state(text: &str, rules: &Rules) -> BlockState {
    let p = match host_pattern(&shown(text)) {
        Ok(p) => p,
        Err(e) => return BlockState::Refused(e),
    };
    if rules
        .hosts
        .iter()
        .any(|h| h.pattern.as_bytes() == p.as_bytes())
    {
        return BlockState::Refused(format!("host {p} is already blocked"));
    }
    if rules.hosts.len() >= MAX_HOST_BLOCKS {
        return BlockState::Refused(format!("host block limit {MAX_HOST_BLOCKS} reached"));
    }
    BlockState::Block(p)
}

/// The `shown()` form of typed text: it may be pasted from anywhere.
fn shown(text: &str) -> String {
    RawStr::from(text).shown()
}

/// The `BlockHost` request for typed text, without a check: the pattern is
/// the `shown()` form of the text, never its `display()` form or its raw
/// bytes. [`block`] sends it only when [`block_state`] allows it.
pub fn block_request(text: &str) -> Request {
    Request::BlockHost {
        pattern: shown(text).into(),
        comment: RawStr::default(),
    }
}

/// Block a typed pattern (the terminal UI's `a` in the Hosts tab),
/// checked against `newest` at the click.
pub fn block(text: &str, newest: &Rules) -> Result<Request, String> {
    match block_state(text, newest) {
        BlockState::Block(_) => Ok(block_request(text)),
        BlockState::Refused(e) => Err(format!("{e}: nothing sent")),
    }
}

/// The detail line for the typed text: what Block acts on, or why it is
/// off. `display()` form.
pub fn block_detail(text: &str, rules: &Rules) -> String {
    if text.trim().is_empty() {
        return "Type a hostname: ads.example.com blocks that name, *.example.com \
                also every name below it."
            .into();
    }
    match block_state(text, rules) {
        BlockState::Block(p) if p.starts_with("*.") => format!(
            "Block acts on: {} and every name below it",
            rawstr::display(&p[2..])
        ),
        BlockState::Block(p) => format!("Block acts on: {}", rawstr::display(&p)),
        BlockState::Refused(e) => rawstr::display(&e),
    }
}

/// Read the block lists again (the terminal UI's `r`). The daemon answers
/// when there are none.
pub fn reload() -> Request {
    Request::ReloadBlocklists
}

#[cfg(test)]
mod tests;
