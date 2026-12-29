//! The profile picker against sample directories. `list` is compared with
//! the terminal UI's `list_profiles` in `sockowl`
//! (`monitor::tests::profiles_and_suggestions_match_the_daemon`).

use super::*;

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sockowl-client-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn rules_for(dir: &Path, profile: &str) -> Rules {
    let mut r = crate::rules::tests::snapshot(Vec::new(), Vec::new()).rules;
    r.profiles_dir = dir.to_str().unwrap().into();
    r.profile = profile.into();
    r
}

#[test]
fn names_as_the_daemon() {
    assert!(check_name("home").is_ok() && check_name("a-b_9").is_ok());
    for bad in [
        "",
        "Home",
        "a.b",
        "../x",
        "a b",
        &"x".repeat(33),
        "h\u{202e}",
    ] {
        assert!(check_name(bad).is_err(), "{bad:?}");
    }
    assert_eq!(
        check_name("A").unwrap_err(),
        "profile \"A\": use a-z, 0-9, - and _ (at most 32)"
    );
}

#[test]
fn lists_names_only_and_follows_no_link() {
    let dir = temp_dir("profiles");
    for f in [
        "work.toml",
        "home.toml",
        "default.toml",
        "Bad.toml",
        "notes.txt",
        "a\u{202e}.toml",
    ] {
        std::fs::write(dir.join(f), "").unwrap();
    }
    std::fs::create_dir(dir.join("sub.toml")).unwrap();
    // A link among the entries is listed by name; its target is not read.
    std::os::unix::fs::symlink("/nonexistent", dir.join("linked.toml")).unwrap();
    let (names, note) = list(&dir);
    assert_eq!(names, ["default", "home", "linked", "sub", "work"]);
    assert_eq!(note, None);
    // The directory itself must not be a link.
    let link = dir.with_extension("link");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    let (names, note) = list(&link);
    assert_eq!(names, ["default"]);
    assert!(note.unwrap().ends_with("a symbolic link, not listed"));
    std::fs::remove_file(&link).unwrap();
    assert_eq!(list(Path::new("relative")).0, ["default"]);
    let (names, note) = list(&dir.join("missing"));
    assert_eq!(names, ["default"]);
    assert!(note.is_some());
    // Bounded: more names than MAX_NAMES.
    let many = temp_dir("profiles-many");
    for i in 0..MAX_NAMES + 3 {
        std::fs::write(many.join(format!("p{i:04}.toml")), "").unwrap();
    }
    let (names, note) = list(&many);
    assert_eq!(names.len(), MAX_NAMES + 1);
    assert!(note.unwrap().contains("not all listed"));
    std::fs::remove_dir_all(&many).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn picker_loads_the_picked_name_after_the_delay() {
    let dir = temp_dir("profiles-picker");
    for f in ["home.toml", "work.toml"] {
        std::fs::write(dir.join(f), "").unwrap();
    }
    let t0 = Instant::now();
    let r = rules_for(&dir, "work");
    let mut p = Picker::open(&r, t0);
    assert_eq!(p.names(), ["default", "home", "work"]);
    assert_eq!(p.selected(), Some(2), "the active profile");
    assert_eq!(
        p.button(),
        "Load profile work again: unsaved rule changes are lost"
    );
    assert!(p.summary().ends_with("Active: work."));
    assert!(p.request(Some(&r), t0).is_err(), "before the delay");
    p.select(1, t0 + ARM_DELAY);
    assert_eq!(p.button(), "Load profile home");
    let t1 = t0 + ARM_DELAY;
    assert!(!p.ready(t1), "a new pick waits again");
    let t2 = t1 + ARM_DELAY;
    p.select(1, t2);
    assert!(p.ready(t2), "a click on the selected name changes nothing");
    assert_eq!(
        p.request(Some(&r), t2),
        Ok(Request::LoadProfile("home".into()))
    );
    assert!(p.request(None, t2).is_err());
    // Another directory in the newest snapshot: nothing sent.
    let other = rules_for(&dir.join("x"), "work");
    assert!(
        p.request(Some(&other), t2)
            .unwrap_err()
            .contains("profiles directory changed")
    );
    p.select(0, t2);
    assert_eq!(
        p.button(),
        "Load profile default (the rules file sockowld started with)"
    );
    assert_eq!(
        p.request(Some(&r), t2 + ARM_DELAY),
        Ok(Request::LoadProfile("default".into()))
    );
    p.rearm(t2 + ARM_DELAY);
    assert!(
        p.request(Some(&r), t2 + ARM_DELAY).is_err(),
        "the window showed again"
    );
    // An empty directory name: the default directory.
    let mut d = rules_for(&dir, "");
    d.profiles_dir = "".into();
    assert_eq!(dir_of(&d), Path::new(DEFAULT_DIR));
    let p = Picker::open(&d, t0);
    assert_eq!(p.selected(), Some(0), "no profile: default");
    std::fs::remove_dir_all(&dir).unwrap();
}
