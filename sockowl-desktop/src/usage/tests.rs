//! The Usage tab against sample days. The expected rows are what
//! `App::usage_rows` and `draw_usage` of the terminal UI show for the same
//! days.

use super::*;
use sockowl_proto::local::UsageCount;

fn count(name: &str, up: u64, down: u64) -> UsageCount {
    UsageCount {
        name: name.into(),
        up,
        down,
    }
}

fn days(list: Vec<(&str, Vec<UsageCount>, Vec<UsageCount>)>) -> BTreeMap<RawStr, UsageDay> {
    list.into_iter()
        .map(|(d, programs, dests)| {
            (
                RawStr::from(d),
                UsageDay {
                    day: d.into(),
                    programs,
                    dests,
                },
            )
        })
        .collect()
}

/// The days of `windows_add_up_by_age` in `sockowl/src/usage.rs`.
fn sample() -> BTreeMap<RawStr, UsageDay> {
    days(vec![
        (
            "2026-11-23",
            vec![
                count("/usr/bin/curl", 10, 100),
                count("/usr/bin/firefox", 1, 1),
            ],
            vec![count("example.com", 5, 50)],
        ),
        ("2026-11-22", vec![count("/usr/bin/curl", 1, 2)], vec![]),
        ("2026-11-17", vec![count("/usr/bin/curl", 1000, 0)], vec![]),
        ("2026-11-16", vec![count("/usr/bin/curl", 5, 5)], vec![]),
        ("2026-10-01", vec![count("/usr/bin/curl", 7, 7)], vec![]),
    ])
}

const TODAY: &str = "2026-11-23";

#[test]
fn windows_add_up_by_age_as_the_terminal_ui() {
    let rows = super::rows(&sample(), TODAY, &Options::default());
    assert_eq!(rows[0].name, "/usr/bin/curl");
    assert_eq!(rows[0].today, [10, 100]);
    assert_eq!(rows[0].yesterday, [1, 2]);
    assert_eq!(rows[0].week, [1011, 102], "today and the 6 days before");
    assert_eq!(rows[0].month, [1016, 107], "not October");
    assert_eq!(rows[1].today, [1, 1]);
    assert_eq!(
        rows[0].cells(),
        Cells {
            name: "/usr/bin/curl".into(),
            today_down: "100B".into(),
            today_up: "10B".into(),
            yesterday: "3B".into(),
            week: "1.1K".into(),
            month: "1.1K".into(),
        }
    );
    assert_eq!(
        rows[0].detail(),
        "/usr/bin/curl\ntoday 10B↑ 100B↓   yesterday 1B↑ 2B↓   7 days 1011B↑ 102B↓   30 days 1016B↑ 107B↓"
    );
    // Destinations are their own list.
    let o = Options {
        dests: true,
        ..Options::default()
    };
    let d = super::rows(&sample(), TODAY, &o);
    assert_eq!(d.len(), 1);
    assert_eq!((d[0].name.as_str(), d[0].today), ("example.com", [5, 50]));
    assert_eq!(o.title(0), "Destination");
    // No date from the daemon yet, or a broken one: no rows.
    assert!(super::rows(&sample(), "", &Options::default()).is_empty());
}

#[test]
fn sort_and_titles_follow_the_terminal_ui() {
    let d = days(vec![
        (
            "2026-11-23",
            vec![count("/b", 1, 300), count("/a", 500, 1), count("/c", 0, 0)],
            vec![],
        ),
        ("2026-11-22", vec![count("/c", 9000, 0)], vec![]),
    ]);
    let names =
        |o: &Options| -> Vec<String> { rows(&d, TODAY, o).into_iter().map(|r| r.name).collect() };
    let mut o = Options::default();
    // Today ↓ first, largest first.
    assert_eq!(o.title(1), "Today ↓ ▼");
    assert_eq!(names(&o), ["/b", "/a", "/c"]);
    // A click on the same column flips the order (`S`).
    o.click(1);
    assert!(o.reverse);
    assert_eq!(o.title(1), "Today ↓ ▲");
    assert_eq!(names(&o), ["/c", "/a", "/b"]);
    // Another column sorts by it in its normal order (`s`).
    o.click(2);
    assert_eq!((o.sort, o.reverse), (2, false));
    assert_eq!(names(&o), ["/a", "/b", "/c"]);
    o.click(0);
    assert_eq!(o.title(0), "Program ▼");
    assert_eq!(o.title(1), "Today ↓");
    assert_eq!(names(&o), ["/a", "/b", "/c"], "names A to Z");
    o.click(3);
    assert_eq!(names(&o)[0], "/c", "yesterday");
    // Ties by name.
    o.click(5);
    assert_eq!(names(&o), ["/c", "/a", "/b"]);
    // The filter: part of the name, any case.
    o.filter = "B".into();
    assert_eq!(names(&o), ["/b"]);
}

#[test]
fn cells_go_through_display() {
    let bad = "/tmp/a\u{2028}b\u{202e}";
    let d = days(vec![("2026-11-23", vec![count(bad, 1, 1)], vec![])]);
    let r = &rows(&d, TODAY, &Options::default())[0];
    // The row keeps the shown() form; the screen gets display().
    assert_eq!(r.name, RawStr::from(bad).shown());
    assert_eq!(r.cells().name, "/tmp/a?b?");
    assert!(!r.detail().contains(['\u{2028}', '\u{202e}']));
}

#[test]
fn the_selection_stays_with_its_name_and_goes_with_it() {
    let mut t = Table::default();
    let mut d = sample();
    t.update(&d, TODAY, 1, |_| {});
    assert!(!t.stale(1));
    t.select(1);
    assert_eq!(t.selected_row().unwrap().name, "/usr/bin/firefox");
    // Firefox gets busier and moves up: the selection follows it.
    d.get_mut(&RawStr::from("2026-11-23")).unwrap().programs[1].down = 1 << 20;
    assert!(t.stale(2));
    t.update(&d, TODAY, 2, |_| {});
    assert_eq!(t.selected(), Some(0));
    // A new sort replaces the rows at once, and keeps the selection.
    let mut o = t.options().clone();
    o.click(0);
    t.set_options(o.clone());
    assert!(t.stale(2));
    let mut reset = false;
    t.update(&d, TODAY, 2, |op| reset |= matches!(op, Op::Reset(_)));
    assert!(reset);
    assert_eq!(t.selected_row().unwrap().name, "/usr/bin/firefox");
    // Its day goes (a new day began): no selection, nothing else picked.
    d.get_mut(&RawStr::from("2026-11-23"))
        .unwrap()
        .programs
        .truncate(1);
    t.update(&d, TODAY, 3, |_| {});
    assert_eq!(t.selected(), None);
    // Destinations are another list: the selection goes.
    t.select(0);
    o.dests = true;
    t.set_options(o);
    t.update(&d, TODAY, 3, |_| {});
    assert_eq!(t.selected(), None);
}
