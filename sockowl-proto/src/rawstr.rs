//! Strings from untrusted sources: process names, program paths, command
//! lines, DNS names, SNI, comments, interface names.
//!
//! A [`RawStr`] keeps the bytes as they came, so they can be stored and
//! sent back unchanged. It has no `Display`, no `Deref` to `str` and no
//! `AsRef<str>`: the only ways to text are [`RawStr::shown`], which cleans
//! the bytes with [`sanitize`], and [`RawStr::display`], which also cuts
//! the text for the screen (see [`display`]).
//!
//! On the wire a `RawStr` is a string when its bytes are valid UTF-8 (the
//! same bytes as a plain `String` field). Other bytes go as a list of byte
//! values (`[104,105,255]` in JSON): a decoder reads both forms.

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Name of the newtype a `RawStr` serializes as. JSON writes only the
/// inner value; a test serializer uses the name to find string fields
/// that are not a `RawStr`.
pub const RAW_STR: &str = "sockowl::RawStr";

/// The bytes of an untrusted string. See the module documentation.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RawStr(Vec<u8>);

impl RawStr {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        RawStr(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The text to show: invalid UTF-8 becomes U+FFFD, then [`sanitize`]
    /// replaces control and invisible format characters.
    ///
    /// Requests carry this form, and the daemon matches answers and rules
    /// against it: it must not change without a new protocol version.
    pub fn shown(&self) -> String {
        sanitize(&String::from_utf8_lossy(&self.0))
    }

    /// The text for the screen only: the [`shown`](Self::shown) form with
    /// the rules of [`display`]. Never put it in a request.
    pub fn display(&self) -> String {
        display(&String::from_utf8_lossy(&self.0))
    }
}

impl From<String> for RawStr {
    fn from(s: String) -> Self {
        RawStr(s.into_bytes())
    }
}

impl From<&str> for RawStr {
    fn from(s: &str) -> Self {
        RawStr(s.as_bytes().to_vec())
    }
}

/// Shows the bytes escaped, like a byte string literal, so that a test
/// failure or a log line never writes the raw text to a terminal.
impl fmt::Debug for RawStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RawStr(b\"{}\")", self.0.escape_ascii())
    }
}

impl Serialize for RawStr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct(RAW_STR, &Inner(&self.0))
    }
}

struct Inner<'a>(&'a [u8]);

impl Serialize for Inner<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(self.0) {
            Ok(text) => s.serialize_str(text),
            Err(_) => s.serialize_bytes(self.0),
        }
    }
}

impl<'de> Deserialize<'de> for RawStr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(RawVisitor)
    }
}

struct RawVisitor;

impl<'de> Visitor<'de> for RawVisitor {
    type Value = RawStr;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string or a list of bytes")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<RawStr, E> {
        Ok(v.into())
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<RawStr, E> {
        Ok(v.into())
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<RawStr, E> {
        Ok(RawStr(v.to_vec()))
    }

    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<RawStr, E> {
        Ok(RawStr(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<RawStr, A::Error> {
        let mut out =
            Vec::with_capacity(seq.size_hint().unwrap_or(0).min(crate::limits::MAX_STRING));
        while let Some(b) = seq.next_element::<u8>()? {
            out.push(b);
        }
        Ok(RawStr(out))
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<RawStr, D::Error> {
        d.deserialize_any(self)
    }
}

/// Replaces control characters and invisible Unicode format characters
/// (bidi overrides, zero-width chars) with `?`. Process names come from
/// `prctl(PR_SET_NAME)` and DNS names from the network: both are untrusted
/// and could otherwise inject terminal escapes or reorder the displayed text.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || is_format(c) {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// Most combining characters [`display`] keeps after one base character.
pub const MAX_COMBINING: usize = 3;

/// Most characters [`display`] returns, the `…` of a cut text included.
pub const MAX_DISPLAY_CHARS: usize = 1024;

/// Text for the screen only, never for a request: [`sanitize`], then
/// U+2028 and U+2029 (line and paragraph separator) become `?`, a run of
/// combining characters is cut to [`MAX_COMBINING`], and a text longer
/// than [`MAX_DISPLAY_CHARS`] characters is cut in the middle: the start
/// and the end stay, with `…` between them. The end of a path is the
/// program's file name and the end of a host name is its domain; a cut
/// at the end would hide exactly what the user must see.
///
/// Combining characters are found with [`is_combining`], which is an
/// approximation of the general categories Mn and Me.
pub fn display(s: &str) -> String {
    let clean = sanitize(s);
    let mut run = 0;
    let mut chars = clean.chars().filter_map(|c| {
        if is_combining(c) {
            run += 1;
            return (run <= MAX_COMBINING).then_some(c);
        }
        run = 0;
        Some(if matches!(c, '\u{2028}' | '\u{2029}') {
            '?'
        } else {
            c
        })
    });
    let all: Vec<char> = chars.by_ref().collect();
    if all.len() <= MAX_DISPLAY_CHARS {
        return all.into_iter().collect();
    }
    // One third of the start, the rest from the end, `…` between.
    let head = (MAX_DISPLAY_CHARS - 1) / 3;
    let tail = MAX_DISPLAY_CHARS - 1 - head;
    let mut out: String = all[..head].iter().collect();
    out.push('…');
    out.extend(&all[all.len() - tail..]);
    out
}

/// Combining characters of the main combining blocks (U+0300-036F,
/// U+1AB0-1AFF, U+1DC0-1DFF, U+20D0-20FF, U+FE20-FE2F) and the marks
/// that "zalgo" text usually takes from other scripts: Cyrillic
/// U+0483-0489 (with the enclosing marks U+0488-0489), Hebrew
/// U+0591-05C7, Arabic U+0610-061A, U+064B-065F, U+0670, U+06D6-06ED,
/// Thai U+0E31, U+0E34-0E3A, U+0E47-0E4E, Devanagari U+0900-0903,
/// U+093A-094F, U+0951-0957, U+0962-0963, Lao U+0EB1, U+0EB4-0EBC,
/// U+0EC8-0ECE, Tibetan U+0F71-0F84, variation selectors U+FE00-FE0F
/// and U+E0100-E01EF and the kana voicing marks U+3099-309A. This is an
/// approximation of the general categories Mn and Me: marks of other
/// scripts are not found, and some code points in these ranges are not
/// marks (Hebrew punctuation U+05BE, U+05C0, U+05C3, U+05C6, Arabic
/// U+06DD-06DE and U+06E5-06E6, U+06E9). Counting a few non-marks only
/// shortens a run on screen.
pub fn is_combining(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}'
            | '\u{0483}'..='\u{0489}'
            | '\u{0591}'..='\u{05C7}'
            | '\u{0610}'..='\u{061A}'
            | '\u{064B}'..='\u{065F}'
            | '\u{0670}'
            | '\u{06D6}'..='\u{06ED}'
            | '\u{0E31}'
            | '\u{0E34}'..='\u{0E3A}'
            | '\u{0E47}'..='\u{0E4E}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{3099}'..='\u{309A}'
            | '\u{0900}'..='\u{0903}'
            | '\u{093A}'..='\u{094F}'
            | '\u{0951}'..='\u{0957}'
            | '\u{0962}'..='\u{0963}'
            | '\u{0EB1}'
            | '\u{0EB4}'..='\u{0EBC}'
            | '\u{0EC8}'..='\u{0ECE}'
            | '\u{0F71}'..='\u{0F84}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Unicode general category Cf characters that change how text is shown.
pub fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_escapes_and_bidi() {
        assert_eq!(sanitize("evil\x1b]0;pwn\x07"), "evil?]0;pwn?");
        assert_eq!(sanitize("abc\u{202E}gpj.exe"), "abc?gpj.exe");
        assert_eq!(sanitize("zero\u{200B}width"), "zero?width");
        assert_eq!(sanitize("firefox"), "firefox");
        assert_eq!(sanitize("münchen.de"), "münchen.de");
    }

    #[test]
    fn utf8_is_a_json_string() {
        let r = RawStr::from("/usr/bin/curl \"x\" ü");
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(
            json,
            serde_json::to_string("/usr/bin/curl \"x\" ü").unwrap()
        );
        assert_eq!(serde_json::from_str::<RawStr>(&json).unwrap(), r);
    }

    #[test]
    fn other_bytes_are_a_list_and_come_back() {
        let r = RawStr::from_bytes(vec![b'h', b'i', 0xff, 0x1b]);
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(json, "[104,105,255,27]");
        assert_eq!(serde_json::from_str::<RawStr>(&json).unwrap(), r);
    }

    #[test]
    fn shown_is_the_only_text_and_is_clean() {
        let r = RawStr::from_bytes(b"a\x1b]0;x\x07\xffb\xe2\x80\xae".to_vec());
        assert_eq!(r.shown(), "a?]0;x?\u{FFFD}b?");
        assert_eq!(
            format!("{r:?}"),
            r#"RawStr(b"a\x1b]0;x\x07\xffb\xe2\x80\xae")"#
        );
    }

    #[test]
    fn display_replaces_line_and_paragraph_separators() {
        assert_eq!(display("a\u{2028}b\u{2029}c"), "a?b?c");
        assert_eq!(sanitize("a\u{2028}b"), "a\u{2028}b", "shown() keeps them");
    }

    #[test]
    fn display_cuts_runs_of_combining_characters() {
        let zalgo = format!("a{}b", "\u{0301}".repeat(50));
        assert_eq!(
            display(&zalgo),
            format!("a{}b", "\u{0301}".repeat(MAX_COMBINING))
        );
        let mixed = "e\u{0301}\u{1AB0}\u{1DC0}\u{20DD}\u{FE20}x";
        assert_eq!(display(mixed), "e\u{0301}\u{1AB0}\u{1DC0}x");
        // A run at the start has no base character and is cut too.
        assert_eq!(
            display(&"\u{0300}".repeat(9)),
            "\u{0300}".repeat(MAX_COMBINING)
        );
        // Each base character starts a new run.
        assert_eq!(display("e\u{0301}e\u{0301}"), "e\u{0301}e\u{0301}");
    }

    #[test]
    fn display_cuts_long_text_with_an_ellipsis() {
        let exact = "x".repeat(MAX_DISPLAY_CHARS);
        assert_eq!(display(&exact), exact, "at the limit nothing is cut");
        let long = "ü".repeat(MAX_DISPLAY_CHARS + 1);
        let cut = display(&long);
        assert_eq!(cut.chars().count(), MAX_DISPLAY_CHARS);
        assert!(cut.contains("ü…ü"), "counts characters, not bytes");
    }

    #[test]
    fn display_keeps_the_file_name_of_a_long_path() {
        let path = format!("/usr/bin/firefox/{}/evil", "a/".repeat(1100));
        let cut = display(&path);
        assert_eq!(cut.chars().count(), MAX_DISPLAY_CHARS);
        assert!(cut.starts_with("/usr/bin/firefox/"), "{cut}");
        assert!(cut.ends_with("/evil"), "the file name stays visible");
        assert!(cut.contains('…'));
    }

    #[test]
    fn display_cuts_zalgo_marks_of_other_scripts() {
        for mark in [
            '\u{0489}',
            '\u{0591}',
            '\u{064B}',
            '\u{0E48}',
            '\u{0F7A}',
            '\u{094D}',
            '\u{E0100}',
        ] {
            let zalgo = format!("a{}b", mark.to_string().repeat(500));
            let want = format!("a{}b", mark.to_string().repeat(MAX_COMBINING));
            assert_eq!(display(&zalgo), want, "U+{:04X}", mark as u32);
        }
    }

    #[test]
    fn display_also_sanitizes() {
        assert_eq!(display("evil\x1b]0;pwn\x07\u{202E}"), "evil?]0;pwn??");
        assert_eq!(display("münchen.de"), "münchen.de");
    }

    #[test]
    fn raw_display_is_shown_with_the_display_rules() {
        let long = format!("/{}\u{2028}", "a".repeat(5000));
        let r = RawStr::from_bytes([long.as_bytes(), b"\xff"].concat());
        assert_eq!(r.display(), display(&r.shown()));
        assert_eq!(r.shown().chars().count(), 5003, "shown() is not cut");
        assert_eq!(r.display().chars().count(), MAX_DISPLAY_CHARS);
    }

    #[test]
    fn other_json_is_refused() {
        for bad in ["1", "{}", "[256]", "[-1]", "null"] {
            assert!(serde_json::from_str::<RawStr>(bad).is_err(), "{bad}");
        }
    }
}
