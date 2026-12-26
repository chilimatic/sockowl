//! Strings from untrusted sources: process names, program paths, command
//! lines, DNS names, SNI, comments, interface names.
//!
//! A [`RawStr`] keeps the bytes as they came, so they can be stored and
//! sent back unchanged. It has no `Display`, no `Deref` to `str` and no
//! `AsRef<str>`: the only way to text is [`RawStr::shown`], which cleans
//! the bytes with [`sanitize`].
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
    pub fn shown(&self) -> String {
        sanitize(&String::from_utf8_lossy(&self.0))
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
    fn other_json_is_refused() {
        for bad in ["1", "{}", "[256]", "[-1]", "null"] {
            assert!(serde_json::from_str::<RawStr>(bad).is_err(), "{bad}");
        }
    }
}
