//! The Hosts tab against sample snapshots. The expected rows and requests
//! are what `draw_hosts` and `sockowl/src/client.rs` give for the same
//! data; `host_state_matches_the_daemon` in `sockowl` checks the daemon
//! side.

use super::*;
use crate::{procs::Table, rules::tests::snapshot};
use sockowl_proto::local::current::Snapshot;
use sockowl_proto::local::{Blocklist, HostBlock};

fn host(id: u32, pattern: &str, addrs: usize) -> HostBlock {
    HostBlock {
        id,
        pattern: pattern.into(),
        comment: "".into(),
        addrs: (0..addrs)
            .map(|i| std::net::IpAddr::from([192, 0, 2, i as u8 + 1]))
            .collect(),
        hits: 3,
    }
}

fn list(id: u32, path: &str, error: &str) -> Blocklist {
    Blocklist {
        id,
        path: path.into(),
        comment: "ads".into(),
        url: "".into(),
        count: 1200,
        skipped: 2,
        error: error.into(),
        addrs: 7,
        hits: 9,
    }
}

fn snap(hosts: Vec<HostBlock>, lists: Vec<Blocklist>) -> Snapshot {
    let mut s = snapshot(Vec::new(), Vec::new());
    s.rules.hosts = hosts;
    s.rules.blocklists = lists;
    s
}

#[test]
fn rows_hosts_then_lists_as_the_terminal_ui() {
    let s = snap(
        vec![host(1, "*.example.com", 6), host(2, "ads.example.net", 0)],
        vec![
            list(3, "/etc/sockowl/lists/a.txt", ""),
            list(4, "/x.txt", "gone"),
        ],
    );
    let r = rows(&s.rules);
    let ids: Vec<_> = r.iter().map(|r| (r.kind, r.id)).collect();
    assert_eq!(
        ids,
        [
            (Kind::Host, 1),
            (Kind::Host, 2),
            (Kind::List, 3),
            (Kind::List, 4)
        ]
    );
    assert_eq!(
        r[0].what,
        "192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4, +2 more"
    );
    assert_eq!(r[0].addrs, 6);
    assert_eq!(r[1].what, "none seen yet");
    assert_eq!(r[2].what, "1200 names, 2 lines skipped");
    assert_eq!(r[3].what, "not read: gone");
    assert!(!r[2].error && r[3].error);
    let c = r[2].cells();
    assert_eq!(
        (
            c.kind.as_str(),
            c.addrs.as_str(),
            c.hits.as_str(),
            c.name.as_str()
        ),
        ("list", "7", "9", "/etc/sockowl/lists/a.txt")
    );
    assert!(r.iter().all(|r| r.remove == Remove::Yes));
    assert!(
        r[0].detail()
            .ends_with("Remove acts on: host block *.example.com")
    );
    assert!(r[2].detail().contains("(the file stays)"));
}

#[test]
fn cells_and_detail_go_through_display() {
    let mut l = list(1, "/l\u{202e}txt.exe", "bad\u{1b}[31m");
    l.comment = "c\u{200b}".into();
    let s = snap(Vec::new(), vec![l]);
    let r = &rows(&s.rules)[0];
    assert_eq!(r.name, "/l?txt.exe");
    let c = r.cells();
    assert_eq!(c.name, "/l?txt.exe");
    assert_eq!(c.what, "not read: bad?[31m");
    assert_eq!(c.comment, "c?");
    let d = r.detail();
    assert!(!d.contains('\u{202e}') && !d.contains('\u{1b}'), "{d}");
}

/// A pattern from untrusted (pasted) text: the request carries the
/// `shown()` form, not the `display()` form (cut, combining marks) or the
/// raw bytes.
#[test]
fn a_pattern_carries_the_shown_form() {
    let text = format!(
        "a\u{200b}{}e\u{301}\u{301}\u{301}\u{301}.com",
        "x".repeat(1100)
    );
    let raw = RawStr::from(text.as_str());
    let Request::BlockHost { pattern, comment } = block_request(&text) else {
        panic!()
    };
    assert_eq!(pattern.as_bytes(), raw.shown().as_bytes());
    assert_ne!(pattern.as_bytes(), raw.display().as_bytes());
    assert_ne!(pattern.as_bytes(), raw.as_bytes());
    assert!(comment.is_empty());
    // The daemon refuses that pattern, so the window offers no Block.
    let rules = snap(Vec::new(), Vec::new()).rules;
    assert!(matches!(block_state(&text, &rules), BlockState::Refused(_)));
    assert!(block(&text, &rules).is_err());
    // A hostname with a zero-width space shows as `?`: refused, as the
    // daemon refuses `ads.exa?mple.com`.
    let zw = "ads.exa\u{200b}mple.com";
    assert_eq!(
        block_state(zw, &rules),
        BlockState::Refused("host \"ads.exa?mple.com\": not a hostname or *.domain".into())
    );
}

#[test]
fn block_state_follows_add_host() {
    let rules = snap(vec![host(1, "*.example.com", 0)], Vec::new()).rules;
    // The daemon normalizes: case, spaces and a final dot do not count.
    assert_eq!(
        block_state("  ADS.Example.NET. ", &rules),
        BlockState::Block("ads.example.net".into())
    );
    assert_eq!(
        block("  ADS.Example.NET. ", &rules),
        Ok(Request::BlockHost {
            pattern: "  ADS.Example.NET. ".into(),
            comment: "".into()
        })
    );
    assert_eq!(
        block_state("*.EXAMPLE.com", &rules),
        BlockState::Refused("host *.example.com is already blocked".into())
    );
    // A name under the pattern is a different pattern.
    assert_eq!(
        block_state("example.com", &rules),
        BlockState::Block("example.com".into())
    );
    for bad in ["", "*.", "a..b", "a b.com", "*.*.com", &"a".repeat(64)] {
        assert!(
            matches!(block_state(bad, &rules), BlockState::Refused(_)),
            "{bad:?}"
        );
    }
    let full = snap(
        (0..MAX_HOST_BLOCKS as u32)
            .map(|i| host(i, &format!("h{i}.com"), 0))
            .collect(),
        Vec::new(),
    )
    .rules;
    assert_eq!(
        block_state("new.com", &full),
        BlockState::Refused("host block limit 256 reached".into())
    );
    assert_eq!(
        block_detail("*.ads.net", &rules),
        "Block acts on: ads.net and every name below it"
    );
    assert!(block_detail(" ", &rules).starts_with("Type a hostname"));
    assert_eq!(reload(), Request::ReloadBlocklists);
}

#[test]
fn remove_reaches_the_shown_entry_only() {
    let s = snap(
        vec![host(1, "a.com", 0), host(2, "b.com", 0)],
        vec![list(3, "/l.txt", "")],
    );
    let r = rows(&s.rules);
    assert_eq!(r[0].remove(&s.rules), Ok(Request::RemoveHost(1)));
    assert_eq!(r[2].remove(&s.rules), Ok(Request::RemoveHost(3)));
    // Gone, or another entry under the id (a new profile): nothing sent.
    let gone = snap(vec![host(2, "b.com", 0)], Vec::new());
    assert!(r[0].remove(&gone.rules).is_err());
    let other = snap(vec![host(1, "c.com", 0)], vec![list(3, "/m.txt", "")]);
    assert!(r[0].remove(&other.rules).is_err());
    assert!(r[2].remove(&other.rules).is_err());
    // A list and a host with one id: the daemon removes the list, so the
    // host row is unknown; of two hosts with one id, the first.
    let dup = snap(
        vec![
            host(5, "x.com", 0),
            host(5, "y.com", 0),
            host(3, "z.com", 0),
        ],
        vec![list(3, "/l.txt", "")],
    );
    let r = rows(&dup.rules);
    let states: Vec<_> = r.iter().map(|r| r.remove).collect();
    assert_eq!(
        states,
        [Remove::Yes, Remove::Unknown, Remove::Unknown, Remove::Yes]
    );
    assert!(r[1].remove(&dup.rules).is_err());
    assert!(r[2].remove(&dup.rules).is_err());
    assert!(r[1].detail().contains("Remove: unknown"));
    assert_eq!(r[3].remove(&dup.rules), Ok(Request::RemoveHost(3)));
}

#[test]
fn table_keeps_the_selection_and_holds_under_the_pointer() {
    let mut t: Table<Row> = Table::default();
    let s = snap(
        vec![host(1, "a.com", 0), host(2, "b.com", 0)],
        vec![list(1, "/l.txt", "")],
    );
    t.update(rows(&s.rules), 1, |_| {});
    t.select(1);
    assert_eq!(t.selected_row().map(|r| r.id), Some(2));
    // A list and a host with the same id are two rows.
    assert_eq!(t.rows().len(), 3);
    t.set_hover(true);
    assert!(!t.stale(2));
    t.set_hover(false);
    assert!(t.stale(2));
    // b.com goes: no selection, never the row now at its place.
    let s = snap(vec![host(1, "a.com", 0)], vec![list(1, "/l.txt", "")]);
    t.update(rows(&s.rules), 2, |_| {});
    assert_eq!(t.selected(), None);
}

/// Two entries with one id (also with the same bytes): a click on the
/// second selects the second, never the first, and its Remove sends
/// nothing, as the daemon would remove the first.
#[test]
fn rows_with_one_id_keep_their_own_selection() {
    let s = snap(
        vec![
            host(5, "x.com", 0),
            host(5, "y.com", 0),
            host(5, "y.com", 0),
        ],
        Vec::new(),
    );
    let mut t: Table<Row> = Table::default();
    t.update(rows(&s.rules), 1, |_| {});
    assert_eq!(t.rows().len(), 3);
    for i in [1, 2] {
        t.select(i);
        assert_eq!(t.selected(), Some(i));
        let r = t.selected_row().unwrap();
        assert_eq!((r.name.as_str(), r.copy), ("y.com", i - 1));
        assert_eq!(r.remove, Remove::Unknown);
        assert!(r.detail().contains("Remove: unknown"));
        assert!(r.remove(&s.rules).is_err());
    }
    t.select(0);
    assert_eq!(
        t.selected_row().unwrap().remove(&s.rules),
        Ok(Request::RemoveHost(5))
    );
    // x.com goes: the first y.com is now the one the daemon reaches, but
    // the window showed it as shadowed: its click still sends nothing
    // until the window shows it again.
    let after = snap(vec![host(5, "y.com", 0), host(5, "y.com", 0)], Vec::new());
    let shown = &rows(&s.rules)[1];
    assert!(shown.remove(&after.rules).is_err());
    let now = &rows(&after.rules)[0];
    assert_eq!(now.remove(&after.rules), Ok(Request::RemoveHost(5)));
    assert!(rows(&after.rules)[1].remove(&after.rules).is_err());
}
