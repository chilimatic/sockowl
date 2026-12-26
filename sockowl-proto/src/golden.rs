//! Golden files per type and version (tests only).
//!
//! For a type `sockowl/local/request` in version 1 and the JSON codec the
//! file is `testdata/sockowl/local/request/v1.jsonl`, one sample per line.
//! The CBOR codec ([`Cbor`]) writes one sample per line as hex, in
//! `v1.cborhex`.
//!
//! - [`decodes`] reads the file of any version. Each sample must encode
//!   back to the same bytes, so a released version that was edited in
//!   place fails. Then each sample is upcast to the current version and
//!   compared with the expected values. [`decodes_or_refused`] also
//!   expects samples that the upcast refuses.
//! - [`encodes`] writes the current version and compares the bytes with
//!   its file. A type that changes without a new version fails here.
//! - [`every_version_has_a_file`] checks that versions 1 to the current
//!   one each have a file.
//!
//! The bytes only show what the samples use. Samples must set every
//! field, including `Some` for each `Option`, and use large values (for
//! example the maximum of each integer type), so that a changed type
//! changes the bytes.
//!
//! A golden file is never changed after a release. With `UPDATE_GOLDEN=1`
//! the harness creates a missing file of the current version, and only a
//! missing one. It never writes when the variable `CI` is set.

use crate::version::{Refused, ToCurrent, Versioned};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt::Debug;
use std::io::Write;
use std::path::PathBuf;

/// How samples are written into one golden file.
pub(crate) trait Codec {
    /// File extension, without the dot.
    const EXT: &'static str;
    fn write_all<T: Serialize>(samples: &[T]) -> Result<Vec<u8>, String>;
    fn read_all<T: DeserializeOwned>(bytes: &[u8]) -> Result<Vec<T>, String>;
}

/// JSON lines: one sample per line, as on the local socket.
pub(crate) struct Json;

impl Codec for Json {
    const EXT: &'static str = "jsonl";

    fn write_all<T: Serialize>(samples: &[T]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        for s in samples {
            serde_json::to_writer(&mut out, s).map_err(|e| e.to_string())?;
            out.push(b'\n');
        }
        Ok(out)
    }

    fn read_all<T: DeserializeOwned>(bytes: &[u8]) -> Result<Vec<T>, String> {
        let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
        text.lines()
            .enumerate()
            .map(|(i, line)| serde_json::from_str(line).map_err(|e| format!("line {}: {e}", i + 1)))
            .collect()
    }
}

/// Deterministic CBOR, one sample per line as lowercase hex.
pub(crate) struct Cbor;

impl Codec for Cbor {
    const EXT: &'static str = "cborhex";

    fn write_all<T: Serialize>(samples: &[T]) -> Result<Vec<u8>, String> {
        let mut out = String::new();
        for s in samples {
            out += &crate::cbor::hex(&crate::cbor::to_vec(s).map_err(|e| e.to_string())?);
            out.push('\n');
        }
        Ok(out.into_bytes())
    }

    fn read_all<T: DeserializeOwned>(bytes: &[u8]) -> Result<Vec<T>, String> {
        let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
        text.lines()
            .enumerate()
            .map(|(i, line)| {
                let raw = crate::cbor::unhex(line).ok_or(format!("line {}: not hex", i + 1))?;
                crate::cbor::from_slice(&raw).map_err(|e| format!("line {}: {e}", i + 1))
            })
            .collect()
    }
}

fn dir(type_name: &str) -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata");
    for part in type_name.split('/') {
        assert!(
            !part.is_empty() && part != "." && part != "..",
            "bad type name {type_name:?}"
        );
        p.push(part);
    }
    p
}

pub(crate) fn path<K: Codec>(type_name: &str, version: u16) -> PathBuf {
    dir(type_name).join(format!("v{version}.{}", K::EXT))
}

fn read<K: Codec>(type_name: &str, version: u16) -> Result<Vec<u8>, String> {
    let p = path::<K>(type_name, version);
    std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))
}

/// Decodes the golden file of version `V`, checks that every sample
/// encodes back to the same bytes, upcasts every sample and compares the
/// result with `expected`, in order.
pub(crate) fn decodes<K, V, C>(expected: &[C]) -> Result<(), String>
where
    K: Codec,
    V: Versioned + Serialize + DeserializeOwned + ToCurrent<Current = C>,
    C: PartialEq + Debug + Clone,
{
    let expected: Vec<Result<C, Refused>> = expected.iter().cloned().map(Ok).collect();
    decodes_or_refused::<K, V, C>(&expected)
}

/// [`decodes`], where a sample may also expect the upcast to refuse it.
pub(crate) fn decodes_or_refused<K, V, C>(expected: &[Result<C, Refused>]) -> Result<(), String>
where
    K: Codec,
    V: Versioned + Serialize + DeserializeOwned + ToCurrent<Current = C>,
    C: PartialEq + Debug,
{
    let name = format!("{} v{}", V::TYPE, V::VERSION);
    if expected.is_empty() {
        return Err(format!("{name}: no samples"));
    }
    let file = read::<K>(V::TYPE, V::VERSION)?;
    let old: Vec<V> = K::read_all(&file).map_err(|e| format!("{name}: {e}"))?;
    if old.len() != expected.len() {
        return Err(format!(
            "{name}: {} samples in the file, {} expected",
            old.len(),
            expected.len()
        ));
    }
    if K::write_all(&old)? != file {
        return Err(format!(
            "{name}: the released type was changed in place, the file does not \
             encode back to the same bytes"
        ));
    }
    for (i, (old, want)) in old.into_iter().zip(expected).enumerate() {
        let got = old.to_current();
        if &got != want {
            return Err(format!(
                "{name} sample {}: got {got:?}, want {want:?}",
                i + 1
            ));
        }
    }
    Ok(())
}

/// Encodes `samples` of the current version and compares the bytes with
/// its golden file. With `UPDATE_GOLDEN=1` and without `CI`, a missing
/// file is created first.
pub(crate) fn encodes<K, C>(samples: &[C]) -> Result<(), String>
where
    K: Codec,
    C: Versioned + Serialize,
{
    let may_write = std::env::var_os("UPDATE_GOLDEN").is_some_and(|v| v == "1")
        && std::env::var_os("CI").is_none();
    compare::<K, C>(samples, may_write)
}

fn compare<K, C>(samples: &[C], may_write: bool) -> Result<(), String>
where
    K: Codec,
    C: Versioned + Serialize,
{
    if samples.is_empty() {
        return Err(format!("{} v{}: no samples", C::TYPE, C::VERSION));
    }
    let now = K::write_all(samples)?;
    let file = format!("v{}.{}", C::VERSION, K::EXT);
    if !same_as_file(C::TYPE, &file, &now, may_write)? {
        return Err(format!(
            "{} v{} changed without a new version: add a new version and an upcaster, \
             never edit {}",
            C::TYPE,
            C::VERSION,
            path::<K>(C::TYPE, C::VERSION).display()
        ));
    }
    Ok(())
}

/// Compares `now` with the file `file_name` in the directory of
/// `type_name`, for known answers that are not samples of a type (for
/// example hashes). `UPDATE_GOLDEN=1` creates a missing file, as in
/// [`encodes`].
pub(crate) fn fixed_file(type_name: &str, file_name: &str, now: &[u8]) -> Result<(), String> {
    let may_write = std::env::var_os("UPDATE_GOLDEN").is_some_and(|v| v == "1")
        && std::env::var_os("CI").is_none();
    if !same_as_file(type_name, file_name, now, may_write)? {
        return Err(format!(
            "{}: the known answer changed, never edit this file",
            dir(type_name).join(file_name).display()
        ));
    }
    Ok(())
}

fn same_as_file(
    type_name: &str,
    file_name: &str,
    now: &[u8],
    may_write: bool,
) -> Result<bool, String> {
    let p = dir(type_name).join(file_name);
    if may_write {
        std::fs::create_dir_all(dir(type_name)).map_err(|e| e.to_string())?;
        // `create_new`: an existing file is never replaced, also not by a
        // test that runs at the same time.
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)
        {
            f.write_all(now).map_err(|e| e.to_string())?;
        }
    }
    let file = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(file == now)
}

/// The versions that have a golden file, sorted.
pub(crate) fn versions_on_disk<K: Codec>(type_name: &str) -> Vec<u16> {
    let suffix = format!(".{}", K::EXT);
    let mut found: Vec<u16> = std::fs::read_dir(dir(type_name))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            name.strip_prefix('v')?.strip_suffix(&suffix)?.parse().ok()
        })
        .collect();
    found.sort_unstable();
    found
}

/// Checks that versions 1 to `current` each have exactly one golden file.
pub(crate) fn every_version_has_a_file<K: Codec>(
    type_name: &str,
    current: u16,
) -> Result<(), String> {
    let want: Vec<u16> = (1..=current).collect();
    let got = versions_on_disk::<K>(type_name);
    if got != want {
        return Err(format!(
            "{type_name}: golden files for versions {got:?}, expected {want:?}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::Upcast;
    use serde::Deserialize;

    // An example type in two versions. Version 2 adds a port.

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ExampleV1 {
        name: String,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ExampleV2 {
        name: String,
        port: u16,
    }

    const EXAMPLE: &str = "sockowl/test/example";

    impl Versioned for ExampleV1 {
        const TYPE: &'static str = EXAMPLE;
        const VERSION: u16 = 1;
    }
    impl Versioned for ExampleV2 {
        const TYPE: &'static str = EXAMPLE;
        const VERSION: u16 = 2;
    }
    impl Upcast for ExampleV1 {
        type Next = ExampleV2;
        fn upcast(self) -> Result<ExampleV2, Refused> {
            Ok(ExampleV2 {
                name: self.name,
                port: 0,
            })
        }
    }
    crate::versions!(ExampleV1 => ExampleV2);

    fn current_samples() -> Vec<ExampleV2> {
        vec![
            ExampleV2 {
                name: "web1".into(),
                port: 7466,
            },
            ExampleV2 {
                name: "ünïcode \"quoted\"".into(),
                port: 65535,
            },
        ]
    }

    #[test]
    fn every_example_version_has_a_file() {
        every_version_has_a_file::<Json>(EXAMPLE, ExampleV2::VERSION).unwrap();
    }

    #[test]
    fn old_example_files_upcast_to_the_current_version() {
        decodes::<Json, ExampleV1, _>(&[
            ExampleV2 {
                name: "web1".into(),
                port: 0,
            },
            ExampleV2 {
                name: String::new(),
                port: 0,
            },
        ])
        .unwrap();
        decodes::<Json, ExampleV2, _>(&current_samples()).unwrap();
    }

    #[test]
    fn current_example_encodes_to_its_file() {
        encodes::<Json, _>(&current_samples()).unwrap();
    }

    // The same type and version with one more field: a change without a
    // new version. The harness must refuse it.

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ExampleV2Changed {
        name: String,
        port: u16,
        tls: bool,
    }
    impl Versioned for ExampleV2Changed {
        const TYPE: &'static str = EXAMPLE;
        const VERSION: u16 = 2;
    }
    // Not `versions!`: that macro refuses a chain that starts at 2.
    impl ToCurrent for ExampleV2Changed {
        type Current = Self;
        fn to_current(self) -> Result<Self, Refused> {
            Ok(self)
        }
    }

    #[test]
    fn a_changed_field_without_a_new_version_fails() {
        let changed: Vec<_> = current_samples()
            .into_iter()
            .map(|s| ExampleV2Changed {
                name: s.name,
                port: s.port,
                tls: false,
            })
            .collect();
        // `compare` without write access: this test must never create the
        // file, also not with UPDATE_GOLDEN=1.
        let err = compare::<Json, _>(&changed, false).unwrap_err();
        assert!(err.contains("changed without a new version"), "{err}");
        // Reading the released file with the changed struct also fails,
        // because the new field is missing.
        assert!(decodes::<Json, ExampleV2Changed, _>(&changed).is_err());
    }

    #[test]
    fn a_renamed_field_does_not_decode() {
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Renamed {
            host: String,
        }
        impl Versioned for Renamed {
            const TYPE: &'static str = EXAMPLE;
            const VERSION: u16 = 1;
        }
        crate::versions!(Renamed);
        let err = decodes::<Json, Renamed, _>(&[
            Renamed {
                host: "web1".into(),
            },
            Renamed {
                host: String::new(),
            },
        ])
        .unwrap_err();
        assert!(err.contains("line 1"), "{err}");
    }

    #[test]
    fn a_released_version_edited_in_place_fails() {
        // Version 1 with a new field that has a default: the old file
        // still decodes, but no longer encodes back to the same bytes.
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct EditedV1 {
            name: String,
            #[serde(default)]
            port: u16,
        }
        impl Versioned for EditedV1 {
            const TYPE: &'static str = EXAMPLE;
            const VERSION: u16 = 1;
        }
        crate::versions!(EditedV1);
        let err = decodes::<Json, EditedV1, _>(&[
            EditedV1 {
                name: "web1".into(),
                port: 0,
            },
            EditedV1 {
                name: String::new(),
                port: 0,
            },
        ])
        .unwrap_err();
        assert!(err.contains("changed in place"), "{err}");
    }

    #[test]
    fn no_samples_is_an_error() {
        assert!(decodes::<Json, ExampleV1, ExampleV2>(&[]).is_err());
        assert!(compare::<Json, ExampleV2>(&[], false).is_err());
    }

    #[test]
    fn a_missing_version_file_is_found() {
        let err = every_version_has_a_file::<Json>(EXAMPLE, 3).unwrap_err();
        assert!(err.contains("[1, 2]"), "{err}");
    }

    #[test]
    fn type_names_cannot_leave_testdata() {
        assert!(std::panic::catch_unwind(|| path::<Json>("../etc", 1)).is_err());
        assert!(std::panic::catch_unwind(|| path::<Json>("a//b", 1)).is_err());
    }
}
