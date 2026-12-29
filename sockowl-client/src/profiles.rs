//! The profile picker: the names in sockowld's profiles directory and the
//! request `LoadProfile`.
//!
//! The reference is the terminal UI: `PickProfile` and `list_profiles` in
//! `sockowl/src/client.rs`, and `check_profile_name` and `load_profile`
//! in `sockowl/src/monitor/ruleset.rs`, which the cross-checks in
//! `sockowl` compare with [`list`] and [`check_name`]. Only names are
//! read, never a file, and only from the directory the snapshot names;
//! that directory itself (its last path component) must not be a
//! symbolic link, while links higher up in its path are followed, as the
//! daemon follows them when it loads a profile. Nothing here knows Slint.

use std::{
    ffi::OsStr,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use sockowl_proto::{
    RawStr,
    local::{Rules, current::Request},
    rawstr,
};

use crate::asks::ARM_DELAY;

/// The profile that is the rules file sockowld started with.
pub const DEFAULT: &str = "default";
/// The profiles directory when the snapshot names none: next to the
/// default rules file (`rulefile::DEFAULT_PATH`, `PROFILES_DIR`).
pub const DEFAULT_DIR: &str = "/etc/sockowl/profiles";
/// Directory entries looked at, at most.
pub const MAX_ENTRIES: usize = 4096;
/// Profiles listed, at most (besides "default").
pub const MAX_NAMES: usize = 256;

/// Profile names: lower-case letters, digits, `-` and `_`, 1-32 long, as
/// the daemon's `check_profile_name`, with its text.
pub fn check_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "profile {name:?}: use a-z, 0-9, - and _ (at most 32)"
        ))
    }
}

/// The directory of the snapshot's `profiles_dir`.
pub fn dir_of(r: &Rules) -> PathBuf {
    if r.profiles_dir.is_empty() {
        DEFAULT_DIR.into()
    } else {
        Path::new(OsStr::from_bytes(r.profiles_dir.as_bytes())).to_path_buf()
    }
}

/// "default", then the names of the `<name>.toml` entries of `dir` with a
/// valid name, sorted, as `list_profiles` of the terminal UI. The entries
/// are not opened, so a symbolic link among them is never followed; `dir`
/// must be an absolute path to a directory whose last component is not a
/// symbolic link (links in the components above it are followed).
/// With a note when not all of the directory was listed.
pub fn list(dir: &Path) -> (Vec<String>, Option<String>) {
    let shown = rawstr::display(&dir.to_string_lossy());
    let mut names = Vec::new();
    let mut note = None;
    if !dir.is_absolute() {
        note = Some(format!("{shown}: not an absolute path, not listed"));
    } else {
        match std::fs::symlink_metadata(dir) {
            Err(e) => note = Some(format!("{shown}: {e}")),
            Ok(m) if m.file_type().is_symlink() => {
                note = Some(format!("{shown}: a symbolic link, not listed"));
            }
            Ok(m) if !m.is_dir() => note = Some(format!("{shown}: not a directory")),
            Ok(_) => match std::fs::read_dir(dir) {
                Err(e) => note = Some(format!("{shown}: {e}")),
                Ok(entries) => {
                    let mut seen = 0;
                    for e in entries.flatten() {
                        seen += 1;
                        if seen > MAX_ENTRIES {
                            note = Some(format!(
                                "{shown}: more than {MAX_ENTRIES} entries, not all listed"
                            ));
                            break;
                        }
                        let Ok(name) = e.file_name().into_string() else {
                            continue;
                        };
                        if let Some(stem) = name.strip_suffix(".toml")
                            && check_name(stem).is_ok()
                            && stem != DEFAULT
                        {
                            names.push(stem.to_string());
                        }
                    }
                }
            },
        }
    }
    names.sort();
    if names.len() > MAX_NAMES {
        names.truncate(MAX_NAMES);
        note = Some(format!(
            "{shown}: more than {MAX_NAMES} profiles, not all listed"
        ));
    }
    names.insert(0, DEFAULT.into());
    (names, note)
}

/// The profile picker: the names, the pick, and when Load works.
#[derive(Debug)]
pub struct Picker {
    /// `profiles_dir` of the snapshot the list was made from.
    dir: RawStr,
    names: Vec<String>,
    note: Option<String>,
    /// The active profile at the opening ("default" for none).
    active: String,
    selected: Option<usize>,
    /// Load does nothing before this time.
    armed: Instant,
}

impl Picker {
    /// Lists the profiles directory of the newest snapshot; the active
    /// profile is selected, as in the terminal UI.
    pub fn open(r: &Rules, now: Instant) -> Self {
        let (names, note) = list(&dir_of(r));
        let active = if r.profile.is_empty() {
            DEFAULT.to_string()
        } else {
            r.profile.shown()
        };
        let selected = names.iter().position(|n| *n == active);
        Picker {
            dir: r.profiles_dir.clone(),
            names,
            note,
            active,
            selected,
            armed: now + ARM_DELAY,
        }
    }

    pub fn names(&self) -> &[String] {
        &self.names
    }

    pub fn selected(&self) -> Option<usize> {
        self.selected
    }

    pub fn selected_name(&self) -> Option<&str> {
        self.names.get(self.selected?).map(String::as_str)
    }

    /// Selects the name at `i`. A new pick makes Load wait again; a click
    /// on the selected name changes nothing.
    pub fn select(&mut self, i: usize, now: Instant) {
        if i < self.names.len() && self.selected != Some(i) {
            self.selected = Some(i);
            self.armed = now + ARM_DELAY;
        }
    }

    /// Load waits again: the window showed again.
    pub fn rearm(&mut self, now: Instant) {
        self.armed = now + ARM_DELAY;
    }

    /// What the dialog says above the list: the directory, the active
    /// profile and why not all names show.
    pub fn summary(&self) -> String {
        let dir = if self.dir.is_empty() {
            DEFAULT_DIR.to_string()
        } else {
            self.dir.display()
        };
        let mut s = format!(
            "Profiles in {dir}. Active: {}.",
            rawstr::display(&self.active)
        );
        if let Some(n) = &self.note {
            s.push(' ');
            s.push_str(&rawstr::display(n));
        }
        s
    }

    /// The Load button, naming exactly what it loads. Loading the active
    /// profile again reads its file again: rule changes not saved since
    /// (learned rules too) are lost, and the button says so.
    pub fn button(&self) -> String {
        let name = match self.selected_name() {
            Some(DEFAULT) => "Load profile default (the rules file sockowld started with)".into(),
            Some(n) => format!("Load profile {n}"),
            None => return "Load profile".into(),
        };
        if self.selected_name() == Some(self.active.as_str()) {
            format!("{name} again: unsaved rule changes are lost")
        } else {
            name
        }
    }

    /// How long Load still waits; None when it works or nothing is picked.
    pub fn wait(&self, now: Instant) -> Option<Duration> {
        (self.selected.is_some() && self.armed > now).then(|| self.armed - now)
    }

    /// Whether Load works now: a name is picked and the delay is over.
    pub fn ready(&self, now: Instant) -> bool {
        self.selected.is_some() && now >= self.armed
    }

    /// `LoadProfile` of the picked name, when the delay is over and the
    /// newest snapshot still names the directory the list came from.
    pub fn request(&self, newest: Option<&Rules>, now: Instant) -> Result<Request, String> {
        let Some(name) = self.selected_name() else {
            return Err("no profile selected".into());
        };
        if !self.ready(now) {
            return Err("Load works 1 s after the pick changed: nothing sent".into());
        }
        let Some(newest) = newest else {
            return Err("no rules from sockowld yet: nothing sent".into());
        };
        if newest.profiles_dir != self.dir {
            return Err(
                "sockowld's profiles directory changed since the list was made: nothing sent, open Profiles again"
                    .into(),
            );
        }
        check_name(name)?;
        Ok(Request::LoadProfile(name.into()))
    }
}

#[cfg(test)]
mod tests;
