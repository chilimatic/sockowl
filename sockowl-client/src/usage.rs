//! The Usage tab on wire types: traffic per program or destination for
//! today, yesterday, 7 and 30 days, with filter and sort, kept by name.
//!
//! The reference is the terminal UI: `rows_of` in `sockowl/src/usage.rs`,
//! `App::usage_rows` in `sockowl/src/app.rs` and `draw_usage` in
//! `sockowl/src/ui/logs.rs`. Nothing here knows Slint.

use std::collections::{BTreeMap, HashMap};

use sockowl_proto::{RawStr, local::UsageDay, rawstr};

use crate::{
    conns::human,
    diff::{self, Op},
};

/// The column titles, as `USAGE_COLUMNS` of the terminal UI; the first
/// reads "Destination" for destinations.
pub const COLUMNS: [&str; 6] = [
    "Program",
    "Today ↓",
    "Today ↑",
    "Yesterday",
    "7 days",
    "30 days",
];

/// One program or destination: [up, down] per time window.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Row {
    /// The `shown()` form.
    pub name: String,
    pub today: [u64; 2],
    pub yesterday: [u64; 2],
    /// Today and the 6 days before.
    pub week: [u64; 2],
    /// Today and the 29 days before.
    pub month: [u64; 2],
}

/// The cells of a row, in column order, for the screen.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Cells {
    pub name: String,
    pub today_down: String,
    pub today_up: String,
    pub yesterday: String,
    pub week: String,
    pub month: String,
}

fn sum(w: [u64; 2]) -> u64 {
    w[0] + w[1]
}

impl Row {
    /// Every cell through `display()`.
    pub fn cells(&self) -> Cells {
        let h = |n: u64| human(n as f64);
        Cells {
            name: rawstr::display(&self.name),
            today_down: h(self.today[1]),
            today_up: h(self.today[0]),
            yesterday: h(sum(self.yesterday)),
            week: h(sum(self.week)),
            month: h(sum(self.month)),
        }
    }

    /// The detail pane: the name in full (`display()` form) and each
    /// window up and down.
    pub fn detail(&self) -> String {
        let h = |w: [u64; 2]| format!("{}↑ {}↓", human(w[0] as f64), human(w[1] as f64));
        format!(
            "{}\ntoday {}   yesterday {}   7 days {}   30 days {}",
            rawstr::display(&self.name),
            h(self.today),
            h(self.yesterday),
            h(self.week),
            h(self.month)
        )
    }
}

/// What the user chose above the table.
#[derive(Debug, Clone, PartialEq)]
pub struct Options {
    /// Destinations instead of programs (the terminal UI's `d`).
    pub dests: bool,
    /// The sort column, an index into [`COLUMNS`].
    pub sort: usize,
    pub reverse: bool,
    /// Case-insensitive part of the name.
    pub filter: String,
}

impl Default for Options {
    /// Today's download first, as the terminal UI starts.
    fn default() -> Self {
        Options {
            dests: false,
            sort: 1,
            reverse: false,
            filter: String::new(),
        }
    }
}

impl Options {
    /// A click on column `i`: sorts by it (the terminal UI's `s`), or
    /// flips the order when it sorts already (`S`).
    pub fn click(&mut self, i: usize) {
        if i == self.sort {
            self.reverse = !self.reverse;
        } else if i < COLUMNS.len() {
            self.sort = i;
            self.reverse = false;
        }
    }

    /// The title of column `i`, with ▼ on the sort column, ▲ when the
    /// order is reversed (`usage_header` of the terminal UI).
    pub fn title(&self, i: usize) -> String {
        let c = if i == 0 && self.dests {
            "Destination"
        } else {
            COLUMNS[i]
        };
        if i == self.sort {
            format!("{c} {}", if self.reverse { "▲" } else { "▼" })
        } else {
            c.to_string()
        }
    }
}

/// Days since 1970-01-01 of `YYYY-MM-DD` (`day_number` of the terminal
/// UI, Howard Hinnant's `days_from_civil`).
pub fn day_number(s: &str) -> Option<i64> {
    let mut it = s.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (y, m, d) = (it.next()??, it.next()??, it.next()??);
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// The rows of the days up to `today` (the daemon's date), filtered and
/// sorted as `App::usage_rows`: names A to Z, byte counts largest first
/// (ties by name), `reverse` flips the order.
pub fn rows(days: &BTreeMap<RawStr, UsageDay>, today: &str, o: &Options) -> Vec<Row> {
    let Some(t) = day_number(today) else {
        return Vec::new();
    };
    let mut rows: HashMap<String, Row> = HashMap::new();
    for day in days.values() {
        let Some(d) = day_number(&day.day.shown()) else {
            continue;
        };
        let age = t - d;
        if !(0..30).contains(&age) {
            continue;
        }
        // One count per shown name and day, the later one winning, as
        // the terminal UI's conversion into its usage file.
        let counts: BTreeMap<String, [u64; 2]> = if o.dests { &day.dests } else { &day.programs }
            .iter()
            .map(|c| (c.name.shown(), [c.up, c.down]))
            .collect();
        for (name, v) in counts {
            let r = rows.entry(name.clone()).or_insert_with(|| Row {
                name,
                ..Row::default()
            });
            let add = |w: &mut [u64; 2]| {
                w[0] += v[0];
                w[1] += v[1];
            };
            add(&mut r.month);
            if age < 7 {
                add(&mut r.week);
            }
            if age == 1 {
                add(&mut r.yesterday);
            }
            if age == 0 {
                add(&mut r.today);
            }
        }
    }
    let needle = o.filter.to_lowercase();
    let mut out: Vec<Row> = rows
        .into_values()
        .filter(|r| needle.is_empty() || r.name.to_lowercase().contains(&needle))
        .collect();
    let key = |r: &Row| match o.sort {
        1 => r.today[1],
        2 => r.today[0],
        3 => sum(r.yesterday),
        4 => sum(r.week),
        _ => sum(r.month),
    };
    if o.sort == 0 {
        out.sort_by(|a, b| a.name.cmp(&b.name));
    } else {
        out.sort_by(|a, b| key(b).cmp(&key(a)).then(a.name.cmp(&b.name)));
    }
    if o.reverse {
        out.reverse();
    }
    out
}

/// The rows the window shows and the selected one, kept by name. See
/// [`crate::conns::Table`]: the same diff, and the selection never moves
/// to another name.
#[derive(Debug, Default)]
pub struct Table {
    rows: Vec<Row>,
    selected: Option<String>,
    /// `State::usage_updates` at the newest diff.
    applied: Option<u64>,
    options: Options,
    dirty: bool,
}

impl Table {
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    pub fn options(&self) -> &Options {
        &self.options
    }

    /// New options take effect at the next diff. Programs and
    /// destinations are other lists: the selection goes.
    pub fn set_options(&mut self, o: Options) {
        if o.dests != self.options.dests {
            self.selected = None;
        }
        if o != self.options {
            self.options = o;
            self.dirty = true;
        }
    }

    pub fn stale(&self, updates: u64) -> bool {
        self.dirty || self.applied != Some(updates)
    }

    pub fn select(&mut self, i: usize) {
        if let Some(r) = self.rows.get(i) {
            self.selected = Some(r.name.clone());
        }
    }

    pub fn selected(&self) -> Option<usize> {
        let name = self.selected.as_ref()?;
        self.rows.iter().position(|r| &r.name == name)
    }

    pub fn selected_row(&self) -> Option<&Row> {
        self.selected().map(|i| &self.rows[i])
    }

    /// Diffs the rows of `days` (change number `updates`) against the
    /// shown ones and calls `apply` for each change.
    pub fn update(
        &mut self,
        days: &BTreeMap<RawStr, UsageDay>,
        today: &str,
        updates: u64,
        apply: impl FnMut(Op<Row>),
    ) {
        let new = rows(days, today, &self.options);
        let reset = self.dirty;
        self.applied = Some(updates);
        self.dirty = false;
        diff::update(&mut self.rows, new, reset, |r| r.name.clone(), apply);
        if self.selected().is_none() {
            self.selected = None;
        }
    }
}

#[cfg(test)]
mod tests;
