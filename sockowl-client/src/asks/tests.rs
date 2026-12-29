//! Ask mode against sample questions.

use super::*;
use sockowl_proto::local::ConnKey;
use std::net::IpAddr;

fn conn(port: u16) -> ConnKey {
    ConnKey {
        remote_addr: [0; 16],
        local_port: port,
        remote_port: 443,
        family: 4,
        proto: 6,
        _pad: [0; 2],
    }
}

pub(crate) fn dest(remote: &str, port: u16, host: Option<&str>) -> Dest {
    Dest {
        remote: remote.parse::<IpAddr>().unwrap(),
        port,
        proto: 6,
        host: host.map(RawStr::from),
        conns: vec![conn(40_000)],
    }
}

pub(crate) fn prompt(n: u64, exe: &str, dests: Vec<Dest>) -> Prompt {
    Prompt {
        id: AskId { boot: 7, n },
        pid: 100 + n as u32,
        comm: "curl".into(),
        exe: exe.into(),
        user: "j".into(),
        dests,
        since: 0,
        selected: 0,
        scope: Scope::Program,
    }
}

fn ids(a: &Asks) -> Vec<u64> {
    a.rows().iter().map(|r| r.id().n).collect()
}

fn later(t: Instant) -> Instant {
    t + ARM_DELAY
}

#[test]
fn new_questions_go_at_the_end_and_open_ones_keep_their_place() {
    let t = Instant::now();
    let mut a = Asks::default();
    let d = || vec![dest("1.1.1.1", 443, None)];
    a.update(&[prompt(2, "/b", d()), prompt(1, "/a", d())], 1, t, |_| {});
    assert_eq!(ids(&a), [2, 1]);
    // The daemon lists a new question first: it still goes at the end,
    // and only a push reaches the model.
    let mut ops = Vec::new();
    a.update(
        &[
            prompt(3, "/c", d()),
            prompt(2, "/b", d()),
            prompt(1, "/a", d()),
        ],
        2,
        t,
        |op| ops.push(format!("{op:?}").split('(').next().unwrap().to_string()),
    );
    assert_eq!(ids(&a), [2, 1, 3]);
    assert_eq!(ops, ["Push"]);
    // The age changes with every snapshot; the rows do not.
    let mut aged = prompt(1, "/a", d());
    aged.since = 5_000;
    let mut n = 0;
    a.update(
        &[prompt(2, "/b", d()), aged, prompt(3, "/c", d())],
        3,
        t,
        |_| n += 1,
    );
    assert_eq!(n, 0);
}

#[test]
fn allow_waits_after_a_pick_and_after_each_change() {
    let t = Instant::now();
    let mut a = Asks::default();
    let q = prompt(1, "/usr/bin/curl", vec![dest("1.1.1.1", 443, None)]);
    a.update(std::slice::from_ref(&q), 1, t, |_| {});
    // Nothing picked: no answer at all.
    assert!(a.request(false, true, later(t)).is_err());
    a.select(0, t);
    assert!(!a.allow_ready(t));
    assert_eq!(a.allow_wait(t), Some(ARM_DELAY));
    assert!(a.request(true, false, t).is_err());
    assert!(a.request(true, true, t).is_err());
    // Deny works at once.
    assert!(a.request(false, false, t).is_ok());
    assert!(a.request(false, true, t).is_ok());
    let t1 = later(t);
    assert!(a.allow_ready(t1) && a.allow_wait(t1).is_none());
    assert!(a.request(true, false, t1).is_ok());
    // A click on the selected question is no change.
    a.select(0, t1);
    assert!(a.allow_ready(t1));
    // The selected question gets a destination: Allow waits again.
    let mut q2 = q.clone();
    q2.dests.push(dest("2.2.2.2", 80, None));
    a.update(std::slice::from_ref(&q2), 2, t1, |_| {});
    assert!(!a.allow_ready(t1));
    let t2 = later(t1);
    assert!(a.allow_ready(t2));
    // Another question appears: the selected one did not change.
    a.update(
        &[q2.clone(), prompt(2, "/x", vec![dest("3.3.3.3", 1, None)])],
        3,
        t2,
        |_| {},
    );
    assert!(a.allow_ready(t2));
    // Each pick of the user changes the Allow button: it waits again.
    for f in [
        (|a: &mut Asks, t| a.next_scope(t)) as fn(&mut Asks, Instant),
        |a, t| a.next_time(t),
        |a, t| a.pick_dest(1, t),
        |a, t| a.rearm(t),
    ] {
        let t = Instant::now() + Duration::from_secs(60);
        f(&mut a, t);
        assert!(!a.allow_ready(t));
        assert!(a.allow_ready(later(t)));
    }
}

#[test]
fn the_answer_names_the_shown_question_when_the_list_changes() {
    let t = Instant::now();
    let mut a = Asks::default();
    let d = |ip| vec![dest(ip, 443, None)];
    a.update(
        &[prompt(1, "/a", d("1.1.1.1")), prompt(2, "/b", d("2.2.2.2"))],
        1,
        t,
        |_| {},
    );
    a.select(1, t);
    // Question 1 goes, question 3 comes: question 2 moves to index 0 and
    // 3 takes index 1, the one the user clicked.
    a.update(
        &[
            prompt(2, "/b", d("2.2.2.2")),
            prompt(3, "/evil", d("6.6.6.6")),
        ],
        2,
        t,
        |_| {},
    );
    assert_eq!(a.selected(), Some(0));
    let Request::Answer {
        question,
        exe,
        dest,
        ..
    } = a.request(false, true, t).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        (question, exe.shown(), dest.remote.to_string()),
        (AskId { boot: 7, n: 2 }, "/b".into(), "2.2.2.2".into())
    );
}

#[test]
fn a_question_that_goes_away_leaves_no_pick() {
    let t = Instant::now();
    let mut a = Asks::default();
    let d = |ip| vec![dest(ip, 443, None)];
    a.update(
        &[prompt(1, "/a", d("1.1.1.1")), prompt(2, "/b", d("2.2.2.2"))],
        1,
        t,
        |_| {},
    );
    a.select(0, t);
    a.update(&[prompt(2, "/b", d("2.2.2.2"))], 2, t, |_| {});
    // Question 2 now sits at index 0: it is not selected.
    assert_eq!((a.selected(), a.detail()), (None, String::new()));
    assert!(!a.can_answer() && !a.allow_ready(later(t)));
    assert_eq!(
        a.request(false, true, later(t)),
        Err("no question selected".into())
    );
    // Question 1 comes back (same id): still no selection.
    a.update(
        &[prompt(2, "/b", d("2.2.2.2")), prompt(1, "/a", d("1.1.1.1"))],
        3,
        t,
        |_| {},
    );
    assert_eq!(a.selected(), None);
}

#[test]
fn a_picked_destination_that_goes_away_leaves_no_destination() {
    let t = Instant::now();
    let mut a = Asks::default();
    let both = vec![dest("1.1.1.1", 443, None), dest("2.2.2.2", 443, None)];
    a.update(&[prompt(1, "/a", both)], 1, t, |_| {});
    a.select(0, t);
    assert_eq!(a.picked().unwrap().0, 0);
    // Destination 1 was answered elsewhere: 2 moves up, but is not picked.
    a.update(
        &[prompt(1, "/a", vec![dest("2.2.2.2", 443, None)])],
        2,
        t,
        |_| {},
    );
    assert!(a.selected().is_some() && a.picked().is_none());
    assert!(!a.can_answer());
    assert_eq!(
        a.request(false, true, later(t)),
        Err("no destination selected".into())
    );
    assert!(a.detail().ends_with("pick a destination"), "{}", a.detail());
    a.pick_dest(0, t);
    assert!(a.can_answer());
}

#[test]
fn labels_carry_the_scope_and_the_time() {
    let t = Instant::now();
    let mut a = Asks::default();
    let q = prompt(
        1,
        "/usr/bin/curl",
        vec![dest("1.1.1.1", 443, Some("example.com"))],
    );
    a.update(&[q], 1, t, |_| {});
    a.select(0, t);
    assert_eq!(
        a.rule_label(true),
        "Allow this program to any destination until sockowld stops"
    );
    a.next_scope(t);
    a.next_time(t);
    assert_eq!(
        a.rule_label(false),
        "Deny this program to tcp port 443, any host for 1 hour"
    );
    a.next_scope(t);
    a.next_time(t);
    assert_eq!(
        a.rule_label(true),
        "Allow this program to the selected destination always"
    );
    assert_eq!(
        a.detail(),
        "/usr/bin/curl\npid 101, user j: curl\n1 connections to 1 destinations\n\
         selected: 1.1.1.1  tcp 443  ×1  example.com\n\
         rule: out exe /usr/bin/curl tcp port 443 host 1.1.1.1"
    );
    let Request::Answer { scope, answer, .. } = a.request(true, false, later(t)).unwrap() else {
        panic!()
    };
    assert_eq!(
        (scope, answer),
        (
            Scope::Destination,
            Answer::Rule {
                allow: true,
                time: RuleTime::Always
            }
        )
    );
}

#[test]
fn without_an_exe_there_is_no_program_rule() {
    let t = Instant::now();
    let mut a = Asks::default();
    let mut q = prompt(1, "", vec![dest("1.1.1.1", 53, None)]);
    q.pid = 0;
    a.update(&[q], 1, t, |_| {});
    assert!(a.rows()[0].cells().exe.starts_with("unknown process"));
    a.select(0, t);
    // The pick starts with the narrowest scope: a rule without an exe
    // covers every process.
    assert_eq!(a.scope(), &Scope::Destination);
    assert_eq!(
        a.rule_label(true),
        "Allow any process to the selected destination until sockowld stops"
    );
    a.next_scope(t);
    assert_eq!(a.scope(), &Scope::Program);
    assert!(!a.can_rule() && a.can_answer());
    assert!(a.request(false, false, later(t)).is_err());
    assert!(a.request(false, true, later(t)).is_ok());
}

#[test]
fn text_is_shown_through_display_and_sent_in_the_shown_form() {
    let t = Instant::now();
    let mut a = Asks::default();
    let long = format!("/tmp/a\u{200b}b/{}", "x".repeat(2000));
    let mut q = prompt(1, &long, vec![dest("1.1.1.1", 443, Some("ev\u{2028}il"))]);
    q.comm = "c\u{202e}m".into();
    a.update(&[q], 1, t, |_| {});
    let c = a.rows()[0].cells();
    // The file name first, the directory after it; display() cuts.
    assert!(
        c.exe.starts_with("xxx") && c.exe.ends_with("   in /tmp/a?b"),
        "{}",
        c.exe
    );
    assert!(
        c.exe.chars().count() < long.chars().count(),
        "display() cuts"
    );
    assert_eq!(c.who, "pid 101, user j: c?m");
    a.select(0, t);
    // The detail has the full path (display() form) first.
    assert!(
        a.detail()
            .starts_with(&RawStr::from(long.as_str()).display())
    );
    assert!(
        a.detail().contains("1.1.1.1  tcp 443  ×1  ev?il"),
        "{}",
        a.detail()
    );
    // The request carries the full shown() path, never the cut one.
    let Request::Answer { exe, .. } = a.request(false, true, t).unwrap() else {
        panic!()
    };
    assert_eq!(
        exe.as_bytes(),
        RawStr::from(long.as_str()).shown().as_bytes()
    );
    assert!(exe.shown().starts_with("/tmp/a?b/") && exe.shown().len() > 2000);
}

#[test]
fn a_lost_race_reads_already_answered() {
    let t = Instant::now();
    let mut a = Asks::default();
    a.update(
        &[prompt(1, "/a", vec![dest("1.1.1.1", 443, None)])],
        1,
        t,
        |_| {},
    );
    a.select(0, t);
    let req = a.request(false, true, t).unwrap();
    for msg in [
        "question already answered or timed out",
        "destination already answered or not in the question: nothing done",
    ] {
        let r = Reply {
            req: req.clone(),
            msg: msg.into(),
        };
        assert_eq!(reply_text(&r), ALREADY_ANSWERED);
    }
    let r = Reply {
        req: req.clone(),
        msg: "denied curl to 1.1.1.1:443 once\u{1b}".into(),
    };
    assert_eq!(reply_text(&r), "denied curl to 1.1.1.1:443 once?");
    // Only an answer's reply is read that way.
    let r = Reply {
        req: Request::SaveRules,
        msg: "question already answered or timed out".into(),
    };
    assert_eq!(reply_text(&r), "question already answered or timed out");
}

#[test]
fn what_a_program_controls_comes_last_in_a_row() {
    let q = prompt(
        1,
        "/usr/bin/curl",
        vec![dest("1.1.1.1", 443, Some("example.com"))],
    );
    let r = Row::new(&q);
    let c = r.cells();
    assert_eq!(c.exe, "curl   in /usr/bin");
    assert_eq!(c.who, "pid 101, user j: curl");
    assert_eq!(dest_label(&q.dests[0]), "1.1.1.1  tcp 443  ×1  example.com");
    assert_eq!(
        dest_label(&dest("1.1.1.1", 443, None)),
        "1.1.1.1  tcp 443  ×1"
    );
    assert_eq!(
        Row::new(&prompt(2, "/init", Vec::new())).cells().exe,
        "init   in /"
    );
}

#[test]
fn retries_keep_allow_armed_and_a_new_destination_rearms() {
    let t = Instant::now();
    let mut a = Asks::default();
    let mut q = prompt(1, "/usr/bin/curl", vec![dest("1.1.1.1", 443, None)]);
    a.update(std::slice::from_ref(&q), 1, t, |_| {});
    a.select(0, t);
    let t1 = later(t);
    assert!(a.allow_ready(t1));
    // The program retries: each try adds a connection, every snapshot.
    for n in 2..10 {
        q.dests[0].conns.push(conn(40_000 + n as u16));
        q.since = n * 1000;
        a.update(std::slice::from_ref(&q), n, t1, |_| {});
        assert!(a.allow_ready(t1), "snapshot {n}");
    }
    // A new destination re-arms; so does a changed name.
    q.dests.push(dest("2.2.2.2", 443, None));
    a.update(std::slice::from_ref(&q), 20, t1, |_| {});
    assert!(!a.allow_ready(t1));
    let t2 = later(t1);
    q.dests[0].host = Some("example.com".into());
    a.update(std::slice::from_ref(&q), 21, t2, |_| {});
    assert!(!a.allow_ready(t2));
}
