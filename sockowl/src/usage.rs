//! Traffic per program and per destination and day. `sockowld` adds the
//! bytes of each flow to its program (exe path, else process name) and its
//! destination (registrable domain, else address) for the local date, and
//! keeps 400 days. Today is in `/var/lib/sockowl/usage.json`, written every
//! minute; the older days are in `usage-history.json` next to it, written
//! once a day (root, group `sockowl`, 0640). It sends the last 30 days to
//! a new UI and then today every SEND_EVERY over the socket (Usage tab);
//! `sockowl --local` reads both files.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Write as _,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use sockowl_common::FlowKey;

use crate::collector::Flow;

pub const DEFAULT_PATH: &str = "/var/lib/sockowl/usage.json";
/// Days kept.
const KEEP_DAYS: usize = 400;
/// Programs and destinations per day at most; the rest add up in OTHER and
/// OTHER_DESTS.
const MAX_PROGRAMS: usize = 2000;
const OTHER: &str = "(other programs)";
const MAX_DESTS: usize = 1000;
const OTHER_DESTS: &str = "(other destinations)";
/// The older days, next to the file of today.
pub const HISTORY_FILE: &str = "usage-history.json";
pub(crate) const UNKNOWN: &str = "(unknown)";
/// How often `sockowld` writes the file.
pub const SAVE_EVERY: Duration = Duration::from_secs(60);
/// How often `sockowld` sends today's counts to the UIs.
pub const SEND_EVERY: Duration = Duration::from_secs(10);
/// Days a new UI gets: the longest window of the Usage tab.
pub const SEND_DAYS: i64 = 30;

const _: () = assert!(MAX_PROGRAMS < sockowl_proto::limits::MAX_LIST && MAX_DESTS < sockowl_proto::limits::MAX_LIST);
const LOOPBACK_IFINDEX: u32 = 1;

/// Date (YYYY-MM-DD) -> program -> [bytes up, bytes down], and the same
/// per destination.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UsageFile {
    pub days: BTreeMap<String, BTreeMap<String, [u64; 2]>>,
    #[serde(default)]
    pub dests: BTreeMap<String, BTreeMap<String, [u64; 2]>>,
}

/// Some days of the usage, as `sockowld` sends them to the UIs. Each day
/// in `file` replaces the same day the UI has.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsageUpdate {
    /// The daemon's local date: the windows count back from it.
    pub today: String,
    pub file: UsageFile,
}

/// One program in the Usage tab: [up, down] per time window.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsageRow {
    pub program: String,
    pub today: [u64; 2],
    pub yesterday: [u64; 2],
    /// Today and the 6 days before.
    pub week: [u64; 2],
    /// Today and the 29 days before.
    pub month: [u64; 2],
}

fn add_to(map: &mut BTreeMap<String, BTreeMap<String, [u64; 2]>>, day: &str, key: &str, max: usize, other: &str, up: u64, down: u64) {
    let keys = map.entry(day.to_string()).or_default();
    let key = if keys.contains_key(key) || keys.len() < max { key } else { other };
    let v = keys.entry(key.to_string()).or_default();
    v[0] += up;
    v[1] += down;
}

impl UsageFile {
    pub fn add(&mut self, day: &str, program: &str, up: u64, down: u64) {
        add_to(&mut self.days, day, program, MAX_PROGRAMS, OTHER, up, down);
    }

    pub fn add_dest(&mut self, day: &str, dest: &str, up: u64, down: u64) {
        add_to(&mut self.dests, day, dest, MAX_DESTS, OTHER_DESTS, up, down);
    }

    /// Drops all but the newest KEEP_DAYS days.
    pub fn prune(&mut self) {
        while self.days.len() > KEEP_DAYS {
            self.days.pop_first();
        }
        while self.dests.len() > KEEP_DAYS {
            self.dests.pop_first();
        }
    }

    /// Only the days for which `keep` is true.
    pub fn days_where(&self, keep: impl Fn(&str) -> bool) -> UsageFile {
        let pick = |m: &BTreeMap<String, BTreeMap<String, [u64; 2]>>| {
            m.iter().filter(|(d, _)| keep(d)).map(|(d, v)| (d.clone(), v.clone())).collect()
        };
        UsageFile { days: pick(&self.days), dests: pick(&self.dests) }
    }

    /// Takes the days of `other`: each replaces the same day here.
    pub fn replace_days(&mut self, other: UsageFile) {
        self.days.extend(other.days);
        self.dests.extend(other.dests);
    }

    /// Today, and all other days.
    pub fn split(&self, today: &str) -> (UsageFile, UsageFile) {
        let (mut now, mut old) = (UsageFile::default(), self.clone());
        if let Some(d) = old.days.remove(today) {
            now.days.insert(today.to_string(), d);
        }
        if let Some(d) = old.dests.remove(today) {
            now.dests.insert(today.to_string(), d);
        }
        (now, old)
    }

    /// Adds the days of `other` (the file of today and the history). A day
    /// in both files is the same day written twice (a write between the two
    /// files failed): its counts only grow, so the larger value is right.
    pub fn merge(&mut self, other: UsageFile) {
        for (map, from) in [(&mut self.days, other.days), (&mut self.dests, other.dests)] {
            for (day, keys) in from {
                let to = map.entry(day).or_default();
                for (k, v) in keys {
                    let t = to.entry(k).or_default();
                    t[0] = t[0].max(v[0]);
                    t[1] = t[1].max(v[1]);
                }
            }
        }
    }

    /// Bytes (up and down) of one program or destination for each of the
    /// `n` days up to `today`, oldest first, with the day of the month.
    pub fn series(&self, dests: bool, key: &str, today: &str, n: i64) -> Vec<(String, u64)> {
        let Some(t) = day_number(today) else { return Vec::new() };
        let map = if dests { &self.dests } else { &self.days };
        (0..n)
            .rev()
            .map(|age| {
                let (y, m, d) = crate::rulefile::civil_from_days(t - age);
                let day = format!("{y:04}-{m:02}-{d:02}");
                let v = map.get(&day).and_then(|k| k.get(key)).map_or(0, |v| v[0] + v[1]);
                (format!("{d}"), v)
            })
            .collect()
    }

    /// The programs with their windows up to `today`, the busiest today
    /// first, then by the last 7 days.
    pub fn rows(&self, today: &str) -> Vec<UsageRow> {
        rows_of(&self.days, today)
    }

    /// The same for the destinations.
    pub fn dest_rows(&self, today: &str) -> Vec<UsageRow> {
        rows_of(&self.dests, today)
    }
}

fn rows_of(map: &BTreeMap<String, BTreeMap<String, [u64; 2]>>, today: &str) -> Vec<UsageRow> {
    let Some(t) = day_number(today) else { return Vec::new() };
    let mut rows: HashMap<&str, UsageRow> = HashMap::new();
    for (day, progs) in map {
        let Some(d) = day_number(day) else { continue };
        let age = t - d;
        if !(0..30).contains(&age) {
            continue;
        }
        for (p, v) in progs {
            let r = rows.entry(p).or_insert_with(|| UsageRow { program: p.clone(), ..UsageRow::default() });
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
    let mut out: Vec<UsageRow> = rows.into_values().collect();
    out.sort_by(|a, b| {
        let sum = |w: [u64; 2]| w[0] + w[1];
        sum(b.today).cmp(&sum(a.today)).then(sum(b.week).cmp(&sum(a.week))).then(a.program.cmp(&b.program))
    });
    out
}

/// Days since 1970 of "YYYY-MM-DD".
fn day_number(s: &str) -> Option<i64> {
    let mut it = s.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (y, m, d) = (it.next()??, it.next()??, it.next()??);
    Some(crate::rulefile::days_from_civil(y, m, d))
}

/// Today's local date as YYYY-MM-DD.
pub fn today() -> String {
    let now = crate::rules::unix_now() as libc::time_t;
    // SAFETY: localtime_r writes only into `tm`; both pointers are valid.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&now, &mut tm) }.is_null() {
        return crate::rulefile::utc(now as u64)[..10].to_string();
    }
    format!("{:04}-{:02}-{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday)
}

fn load_one(path: &Path) -> Result<UsageFile, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(UsageFile::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The history file next to the file of today.
pub fn history_path(path: &Path) -> PathBuf {
    path.with_file_name(HISTORY_FILE)
}

/// Reads the file of today and the history. A missing file is an empty one.
pub fn load(path: &Path) -> Result<UsageFile, String> {
    let mut f = load_one(path)?;
    f.merge(load_one(&history_path(path))?);
    Ok(f)
}

/// The counter in `sockowld`.
pub struct Usage {
    pub file: UsageFile,
    path: PathBuf,
    gid: Option<u32>,
    /// Totals of each flow at the last count.
    last: HashMap<FlowKey, (u64, u64)>,
    saved: Instant,
    dirty: bool,
    /// The last save failed: the next error is not reported again.
    failing: bool,
    /// The day the history file was last written for; it is written again
    /// when the day changes.
    history_day: String,
    /// Counts changed since the last update for the UIs, when it went
    /// out, and for which day.
    unsent: bool,
    sent: Option<Instant>,
    sent_day: String,
}

impl Usage {
    /// Starts from the file at `path`. A file that cannot be read is
    /// reported and replaced at the next save.
    pub fn new(path: &Path, gid: Option<u32>) -> (Self, Option<String>) {
        let (file, err) = match load(path) {
            Ok(f) => (f, None),
            Err(e) => (UsageFile::default(), Some(format!("usage file: {e}; starting empty"))),
        };
        let u = Usage {
            file,
            path: path.to_path_buf(),
            gid,
            last: HashMap::new(),
            saved: Instant::now(),
            dirty: false,
            failing: false,
            history_day: String::new(),
            unsent: false,
            sent: None,
            sent_day: String::new(),
        };
        (u, err)
    }

    /// The last SEND_DAYS days up to `today`, for a new UI.
    pub fn recent(&self, today: &str) -> UsageUpdate {
        let t = day_number(today).unwrap_or(0);
        let file = self.file.days_where(|d| day_number(d).is_some_and(|d| (0..SEND_DAYS).contains(&(t - d))));
        UsageUpdate { today: today.to_string(), file }
    }

    /// Today's counts for the UIs, if they changed and SEND_EVERY passed
    /// since the last update. After midnight the update also holds the
    /// day before, with its last counts.
    pub fn update(&mut self, now: Instant, today: &str) -> Option<UsageUpdate> {
        // A new day is sent even without traffic, so the UIs move Today
        // to Yesterday at midnight.
        let new_day = !self.sent_day.is_empty() && today != self.sent_day;
        if !(self.unsent || new_day) || self.sent.is_some_and(|t| now.duration_since(t) < SEND_EVERY) {
            return None;
        }
        self.unsent = false;
        self.sent = Some(now);
        let last = std::mem::replace(&mut self.sent_day, today.to_string());
        let file = self.file.days_where(|d| d == today || d == last);
        Some(UsageUpdate { today: today.to_string(), file })
    }

    /// Adds the bytes since the last count. Only flows on `counted`
    /// interfaces (empty: all but loopback), so traffic that passes a
    /// bridge, a veth and the uplink counts once.
    pub fn count(&mut self, flows: &HashMap<FlowKey, Flow>, counted: &HashSet<u32>, day: &str) {
        // The day the UIs got with their catch-up: a change is sent.
        if self.sent_day.is_empty() {
            self.sent_day = day.to_string();
        }
        let mut seen = HashMap::with_capacity(flows.len());
        for (k, f) in flows {
            let counts = if counted.is_empty() { k.ifindex != LOOPBACK_IFINDEX } else { counted.contains(&k.ifindex) };
            if !counts {
                continue;
            }
            let now = (f.total.tx_bytes, f.total.rx_bytes);
            let before = self.last.get(k).copied().unwrap_or((0, 0));
            // A smaller total: the kernel entry was new (LRU eviction).
            let (up, down) = if now.0 < before.0 || now.1 < before.1 { now } else { (now.0 - before.0, now.1 - before.1) };
            seen.insert(*k, now);
            if up + down > 0 {
                self.file.add(day, &program(f), up, down);
                self.file.add_dest(day, &destination(f), up, down);
                self.dirty = true;
                self.unsent = true;
            }
        }
        self.last = seen;
    }

    /// Writes the file if it changed and SAVE_EVERY passed (or `force`).
    /// Returns an error message the first time writing fails.
    pub fn save(&mut self, now: Instant, force: bool) -> Option<String> {
        if !self.dirty || (!force && now.duration_since(self.saved) < SAVE_EVERY) {
            return None;
        }
        self.saved = now;
        self.file.prune();
        match self.write(&today()) {
            Ok(()) => {
                self.dirty = false;
                self.failing = false;
                None
            }
            Err(e) => {
                let first = !self.failing;
                self.failing = true;
                first.then(|| format!("usage file {}: {e}", self.path.display()))
            }
        }
    }

    /// Writes today's file, and the history when the day changed since
    /// its last write (also the first time, which moves the days of an
    /// older single file into it).
    fn write(&mut self, today: &str) -> std::io::Result<()> {
        let (now, old) = self.file.split(today);
        if self.history_day != today {
            write_private(&history_path(&self.path), serde_json::to_string(&old).unwrap_or_default().as_bytes(), self.gid)?;
            self.history_day = today.to_string();
        }
        write_private(&self.path, serde_json::to_string(&now).unwrap_or_default().as_bytes(), self.gid)
    }
}

impl From<&UsageUpdate> for sockowl_proto::local::UsageV1 {
    fn from(u: &UsageUpdate) -> Self {
        use sockowl_proto::local::{UsageCount, UsageDay};
        let counts = |m: Option<&BTreeMap<String, [u64; 2]>>| {
            m.into_iter().flatten().map(|(k, v)| UsageCount { name: k.as_str().into(), up: v[0], down: v[1] }).collect()
        };
        let days: std::collections::BTreeSet<&String> = u.file.days.keys().chain(u.file.dests.keys()).collect();
        Self {
            today: u.today.as_str().into(),
            days: days
                .into_iter()
                .map(|d| UsageDay { day: d.as_str().into(), programs: counts(u.file.days.get(d)), dests: counts(u.file.dests.get(d)) })
                .collect(),
        }
    }
}

impl From<sockowl_proto::local::UsageV1> for UsageUpdate {
    fn from(w: sockowl_proto::local::UsageV1) -> Self {
        let mut file = UsageFile::default();
        for d in w.days {
            let day = d.day.shown();
            let counts = |c: Vec<sockowl_proto::local::UsageCount>| c.into_iter().map(|c| (c.name.shown(), [c.up, c.down])).collect();
            file.days.insert(day.clone(), counts(d.programs));
            file.dests.insert(day, counts(d.dests));
        }
        UsageUpdate { today: w.today.shown(), file }
    }
}

/// Writes `data` to `path` through a temporary file and rename, mode 0640
/// (0600 on a fleet host), group `gid`: readers never see half a file.
pub(crate) fn write_private(path: &Path, data: &[u8], gid: Option<u32>) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(crate::rulefile::private_mode()).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
    if let Some(gid) = gid {
        std::os::unix::fs::fchown(&f, None, Some(gid))?;
    }
    f.set_permissions(std::fs::Permissions::from_mode(crate::rulefile::private_mode()))?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// The destination a flow counts for: the registrable domain of its
/// hostname, else the remote address.
pub(crate) fn destination(f: &Flow) -> String {
    match &f.host {
        Some(h) if !h.is_empty() => crate::graph::domain(h),
        _ => crate::procmap::normalize(f.remote).ip().to_string(),
    }
}

/// The program a flow counts for.
pub(crate) fn program(f: &Flow) -> String {
    let Some(o) = &f.owner else { return UNKNOWN.into() };
    let exe = o.details.as_ref().map(|d| d.exe.as_str()).filter(|e| !e.is_empty());
    match (&o.container, exe) {
        (Some(c), _) => format!("container:{c}/{}", o.comm),
        (None, Some(e)) => e.to_string(),
        (None, None) if o.comm.is_empty() => UNKNOWN.into(),
        (None, None) => o.comm.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::Collector;
    use sockowl_common::FlowStats;

    #[test]
    fn windows_add_up_by_age() {
        let mut f = UsageFile::default();
        f.add("2026-11-23", "/usr/bin/curl", 10, 100);
        f.add("2026-11-22", "/usr/bin/curl", 1, 2);
        f.add("2026-11-17", "/usr/bin/curl", 1000, 0);
        f.add("2026-11-16", "/usr/bin/curl", 5, 5);
        f.add("2026-10-01", "/usr/bin/curl", 7, 7);
        f.add("2026-11-23", "/usr/bin/firefox", 1, 1);
        let rows = f.rows("2026-11-23");
        assert_eq!(rows[0].program, "/usr/bin/curl", "busiest today first");
        assert_eq!(rows[0].today, [10, 100]);
        assert_eq!(rows[0].yesterday, [1, 2]);
        assert_eq!(rows[0].week, [1011, 102], "today and the 6 days before");
        assert_eq!(rows[0].month, [1016, 107], "not October");
        assert_eq!(rows[1].today, [1, 1]);
    }

    #[test]
    fn programs_per_day_and_days_are_limited() {
        let mut f = UsageFile::default();
        for i in 0..MAX_PROGRAMS + 5 {
            f.add("2026-11-23", &format!("/p{i}"), 1, 0);
        }
        f.add("2026-11-23", "/p0", 1, 0);
        let day = &f.days["2026-11-23"];
        assert_eq!(day.len(), MAX_PROGRAMS + 1);
        assert_eq!((day["/p0"], day[OTHER]), ([2, 0], [5, 0]));
        let last = day_number("2026-11-22").unwrap();
        for age in 0..KEEP_DAYS as i64 + 50 {
            let (y, m, d) = crate::rulefile::civil_from_days(last - age);
            f.add(&format!("{y:04}-{m:02}-{d:02}"), "/x", 1, 1);
            f.add_dest(&format!("{y:04}-{m:02}-{d:02}"), "example.com", 1, 1);
        }
        f.prune();
        assert_eq!(f.dests.len(), KEEP_DAYS);
        assert_eq!(f.days.len(), KEEP_DAYS);
        assert!(f.days.contains_key("2026-11-23"), "the newest stay");
    }

    #[test]
    fn destinations_split_merge_and_series() {
        let mut f = UsageFile::default();
        f.add("2026-11-23", "/a", 1, 2);
        f.add_dest("2026-11-23", "example.com", 1, 2);
        f.add_dest("2026-11-21", "example.com", 10, 0);
        f.add_dest("2026-11-21", "1.1.1.1", 4, 4);
        let (now, old) = f.split("2026-11-23");
        assert_eq!((now.days.len(), now.dests.len(), old.days.len(), old.dests.len()), (1, 1, 0, 1));
        let mut back = now.clone();
        back.merge(old);
        assert_eq!(back, f);
        // A day in both files (a failed write between them) counts once.
        let mut twice = f.clone();
        twice.merge(f.clone());
        assert_eq!(twice, f);
        let rows = f.dest_rows("2026-11-23");
        assert_eq!(rows[0].program, "example.com");
        assert_eq!(rows[0].week, [11, 2]);
        let s = f.series(true, "example.com", "2026-11-23", 4);
        assert_eq!(s, vec![("20".into(), 0), ("21".into(), 10), ("22".into(), 0), ("23".into(), 3)]);
        assert_eq!(f.series(false, "/a", "2026-11-23", 1), vec![("23".into(), 3)]);
    }

    #[test]
    fn counts_deltas_on_counted_interfaces_and_saves() {
        let dir = {
            let _fs = crate::test_fs_lock();
            let d = std::env::temp_dir().join(format!("sockowl-usage-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            d
        };
        let path = dir.join("usage.json");
        let (mut u, err) = Usage::new(&path, None);
        assert!(err.is_none());
        let mut c = Collector::new(30);
        let k = |ifindex| FlowKey { family: 4, proto: 6, local_port: 1, remote_port: 443, ifindex, ..Default::default() };
        c.ingest([(k(2), FlowStats { tx_bytes: 100, rx_bytes: 1000, ..Default::default() })], 1.0);
        c.ingest([(k(9), FlowStats { tx_bytes: 50, rx_bytes: 50, ..Default::default() })], 1.0);
        let counted = HashSet::from([2]);
        u.count(&c.flows, &counted, "2026-11-23");
        c.ingest([(k(2), FlowStats { tx_bytes: 150, rx_bytes: 3000, ..Default::default() })], 1.0);
        u.count(&c.flows, &counted, "2026-11-23");
        assert_eq!(u.file.days["2026-11-23"][UNKNOWN], [150, 3000], "deltas, only interface 2");
        assert_eq!(u.file.dests["2026-11-23"]["0.0.0.0"], [150, 3000], "no hostname: the address");
        // An older day: it goes to the history file, today stays in the file of today.
        u.file.add("2020-01-01", "/old", 5, 5);
        assert!(u.save(Instant::now(), false).is_none() && !path.exists(), "not due yet");
        assert!(u.save(Instant::now(), true).is_none());
        assert_eq!(load(&path).unwrap(), u.file);
        let today_only: UsageFile = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(today_only.days.keys().all(|d| *d == today()), "{:?}", today_only.days.keys());
        let history: UsageFile = serde_json::from_str(&std::fs::read_to_string(history_path(&path)).unwrap()).unwrap();
        assert!(history.days.contains_key("2020-01-01") && history.days.contains_key("2026-11-23"));
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
        let (again, _) = Usage::new(&path, None);
        assert_eq!(again.file, u.file, "a restart goes on from the file");
        std::fs::write(&path, "not json").unwrap();
        assert!(Usage::new(&path, None).1.unwrap().contains("starting empty"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A new UI gets the last 30 days; then today goes out when it changed,
    /// at most every SEND_EVERY, and after midnight the day before once more.
    #[test]
    fn updates_for_the_uis() {
        let (mut u, _) = Usage::new(Path::new("/nonexistent/sockowl/usage.json"), None);
        u.file.add("2026-10-01", "/old", 1, 1);
        u.file.add("2026-11-22", "/a", 1, 2);
        u.file.add_dest("2026-11-23", "example.com", 3, 4);
        let r = u.recent("2026-11-23");
        assert_eq!(r.today, "2026-11-23");
        assert_eq!(r.file.days.keys().collect::<Vec<_>>(), ["2026-11-22"], "not older than 30 days");
        assert_eq!(r.file.dests["2026-11-23"]["example.com"], [3, 4]);
        let t0 = Instant::now();
        assert_eq!(u.update(t0, "2026-11-23"), None, "nothing counted yet");
        let mut c = Collector::new(30);
        let k = FlowKey { family: 4, proto: 6, local_port: 1, remote_port: 443, ifindex: 2, ..Default::default() };
        c.ingest([(k, FlowStats { tx_bytes: 10, rx_bytes: 20, ..Default::default() })], 1.0);
        u.count(&c.flows, &HashSet::new(), "2026-11-23");
        let up = u.update(t0, "2026-11-23").unwrap();
        assert_eq!(up.file.days.keys().collect::<Vec<_>>(), ["2026-11-23"]);
        c.ingest([(k, FlowStats { tx_bytes: 20, rx_bytes: 20, ..Default::default() })], 1.0);
        u.count(&c.flows, &HashSet::new(), "2026-11-24");
        assert_eq!(u.update(t0 + SEND_EVERY / 2, "2026-11-24"), None, "not due yet");
        let up = u.update(t0 + SEND_EVERY, "2026-11-24").unwrap();
        assert_eq!(up.file.days.keys().collect::<Vec<_>>(), ["2026-11-23", "2026-11-24"], "the day before once more");
        // Midnight without traffic: the new day is still sent, once.
        assert_eq!(u.update(t0 + SEND_EVERY * 2, "2026-11-24"), None, "nothing new");
        let up2 = u.update(t0 + SEND_EVERY * 2, "2026-11-25").expect("the new day");
        assert_eq!(up2.today, "2026-11-25");
        assert_eq!(u.update(t0 + SEND_EVERY * 3, "2026-11-25"), None, "sent once");
        let wire = sockowl_proto::local::UsageV1::from(&up);
        assert_eq!(wire.days.len(), 2);
        let back = UsageUpdate::from(wire);
        assert_eq!(back.today, "2026-11-24");
        assert_eq!(back.file.days, up.file.days);
        assert_eq!(back.file.dests, up.file.dests);
        let mut ui = UsageFile::default();
        ui.add("2026-11-24", "/stale", 9, 9);
        ui.replace_days(back.file);
        assert!(!ui.days["2026-11-24"].contains_key("/stale"), "a day is replaced, not added");
    }
}
