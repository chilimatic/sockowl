//! Deterministic CBOR (RFC 8949 section 4.2.1).
//!
//! Every encoded structure of the fleet (event envelope, body, signed
//! structure) uses these rules, so that one value has exactly one
//! encoding:
//!
//! - definite lengths only,
//! - map keys sorted by their encoded bytes (bytewise), no duplicate keys,
//! - the shortest form for every integer and length,
//! - no floats, no tags, and of the simple values only `false`, `true`
//!   and `null`.
//!
//! [`to_vec`] encodes with `ciborium` and sorts the map keys itself,
//! because `ciborium` writes them in field order. [`check`] walks the raw
//! bytes and refuses every break of a rule, and every break of the limits
//! in [`crate::limits`]. [`from_slice`] runs [`check`] and only then
//! decodes with `ciborium`.
//!
//! A signed or hashed structure is read with [`Signed`]: it keeps the
//! bytes it was read from, and they are never encoded again.

use ciborium::Value;
use serde::de::{self, DeserializeOwned, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use std::fmt;

use crate::limits::{MAX_DEPTH, MAX_LIST, MAX_STRING, MAX_UPDATE};

/// Why bytes or a value are not deterministic CBOR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborError {
    /// The input is longer than [`MAX_UPDATE`].
    TooLarge,
    /// The input ends inside an item.
    Truncated,
    /// More bytes after the first item.
    TrailingBytes,
    /// An indefinite length (additional information 31).
    Indefinite,
    /// An integer, length or tag argument not in its shortest form.
    NotShortest,
    /// Map keys not in the order of their encoded bytes.
    UnsortedKeys,
    /// The same map key twice.
    DuplicateKey,
    /// A float (half, single or double).
    Float,
    /// A tag (major type 6).
    Tag,
    /// A simple value other than `false`, `true` and `null`.
    Simple,
    /// Additional information 28 to 30.
    Reserved,
    /// Lists and maps nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// A list or map with more than [`MAX_LIST`] items.
    TooMany,
    /// A text string longer than [`MAX_STRING`] bytes.
    TooLong,
    /// A text string that is not UTF-8.
    InvalidUtf8,
    /// The bytes are canonical, but the decoded value encodes to other
    /// bytes, for example because a key of an `Option` field is missing.
    NotCanonicalValue,
    /// The bytes are canonical, but do not match the type.
    Decode(String),
    /// The value cannot be encoded (for example it holds a float).
    Encode(String),
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            CborError::TooLarge => "input too large",
            CborError::Truncated => "input ends inside an item",
            CborError::TrailingBytes => "bytes after the item",
            CborError::Indefinite => "indefinite length",
            CborError::NotShortest => "integer or length not in its shortest form",
            CborError::UnsortedKeys => "map keys not sorted",
            CborError::DuplicateKey => "duplicate map key",
            CborError::Float => "float",
            CborError::Tag => "tag",
            CborError::Simple => "simple value other than false, true, null",
            CborError::Reserved => "reserved additional information",
            CborError::TooDeep => "nested too deep",
            CborError::TooMany => "too many items",
            CborError::TooLong => "text too long",
            CborError::InvalidUtf8 => "text not UTF-8",
            CborError::NotCanonicalValue => "value does not encode to the same bytes",
            CborError::Decode(e) => return write!(f, "decode: {e}"),
            CborError::Encode(e) => return write!(f, "encode: {e}"),
        };
        f.write_str(s)
    }
}

impl std::error::Error for CborError {}

/// Encodes `value` as deterministic CBOR.
pub fn to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CborError> {
    let v = Value::serialized(value).map_err(|e| CborError::Encode(e.to_string()))?;
    let v = canonical(v)?;
    let out = encode_value(&v)?;
    // The encoder and the decoder follow the same rules: what this
    // function writes, `check` must accept.
    check(&out)?;
    Ok(out)
}

/// Decodes deterministic CBOR. Bytes that break a rule are refused before
/// `ciborium` reads them.
pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CborError> {
    check(bytes)?;
    ciborium::from_reader(bytes).map_err(|e| CborError::Decode(e.to_string()))
}

fn encode_value(v: &Value) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).map_err(|e| CborError::Encode(e.to_string()))?;
    Ok(out)
}

/// Sorts map keys by their encoded bytes and refuses what deterministic
/// CBOR does not allow.
fn canonical(v: Value) -> Result<Value, CborError> {
    Ok(match v {
        Value::Float(_) => return Err(CborError::Float),
        Value::Tag(..) => return Err(CborError::Tag),
        Value::Array(items) => {
            Value::Array(items.into_iter().map(canonical).collect::<Result<_, _>>()?)
        }
        Value::Map(entries) => {
            let mut keyed = Vec::with_capacity(entries.len());
            for (k, val) in entries {
                let k = canonical(k)?;
                keyed.push((encode_value(&k)?, k, canonical(val)?));
            }
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            if keyed.windows(2).any(|w| w[0].0 == w[1].0) {
                return Err(CborError::DuplicateKey);
            }
            Value::Map(keyed.into_iter().map(|(_, k, v)| (k, v)).collect())
        }
        other => other,
    })
}

/// Checks that `bytes` hold exactly one item of deterministic CBOR within
/// the limits.
pub fn check(bytes: &[u8]) -> Result<(), CborError> {
    if bytes.len() > MAX_UPDATE {
        return Err(CborError::TooLarge);
    }
    let mut c = Checker { b: bytes, pos: 0 };
    c.item(0)?;
    if c.pos != bytes.len() {
        return Err(CborError::TrailingBytes);
    }
    Ok(())
}

struct Checker<'a> {
    b: &'a [u8],
    pos: usize,
}

impl Checker<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], CborError> {
        let end = self.pos.checked_add(n).ok_or(CborError::Truncated)?;
        let s = self.b.get(self.pos..end).ok_or(CborError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    /// Reads the head of an item: major type and argument.
    fn head(&mut self) -> Result<(u8, u64), CborError> {
        let first = self.take(1)?[0];
        let (major, info) = (first >> 5, first & 0x1f);
        if major == 7 {
            return match info {
                20..=22 => Ok((7, info.into())),
                25..=27 => Err(CborError::Float),
                31 => Err(CborError::Indefinite),
                28..=30 => Err(CborError::Reserved),
                _ => Err(CborError::Simple),
            };
        }
        let (arg, min) = match info {
            0..=23 => return Ok((major, info.into())),
            24 => (u64::from(self.take(1)?[0]), 24),
            25 => (u64::from(u16::from_be_bytes(self.array()?)), 0x100),
            26 => (u64::from(u32::from_be_bytes(self.array()?)), 0x1_0000),
            27 => (u64::from_be_bytes(self.array()?), 0x1_0000_0000),
            28..=30 => return Err(CborError::Reserved),
            _ => return Err(CborError::Indefinite),
        };
        if arg < min {
            return Err(CborError::NotShortest);
        }
        Ok((major, arg))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CborError> {
        let s = self.take(N)?;
        let mut a = [0; N];
        a.copy_from_slice(s);
        Ok(a)
    }

    fn len(arg: u64, max: usize, err: CborError) -> Result<usize, CborError> {
        match usize::try_from(arg) {
            Ok(n) if n <= max => Ok(n),
            _ => Err(err),
        }
    }

    /// One item; `depth` is the number of lists and maps around it.
    fn item(&mut self, depth: usize) -> Result<(), CborError> {
        let (major, arg) = self.head()?;
        match major {
            0 | 1 | 7 => {}
            2 => {
                let n = Self::len(arg, MAX_UPDATE, CborError::Truncated)?;
                self.take(n)?;
            }
            3 => {
                let n = Self::len(arg, MAX_STRING, CborError::TooLong)?;
                std::str::from_utf8(self.take(n)?).map_err(|_| CborError::InvalidUtf8)?;
            }
            4 | 5 => {
                if depth >= MAX_DEPTH {
                    return Err(CborError::TooDeep);
                }
                let n = Self::len(arg, MAX_LIST, CborError::TooMany)?;
                let mut last_key: Option<(usize, usize)> = None;
                for _ in 0..n {
                    if major == 5 {
                        let start = self.pos;
                        self.item(depth + 1)?;
                        let key = (start, self.pos);
                        if let Some((s, e)) = last_key {
                            match self.b[s..e].cmp(&self.b[key.0..key.1]) {
                                std::cmp::Ordering::Less => {}
                                std::cmp::Ordering::Equal => return Err(CborError::DuplicateKey),
                                std::cmp::Ordering::Greater => {
                                    return Err(CborError::UnsortedKeys);
                                }
                            }
                        }
                        last_key = Some(key);
                    }
                    self.item(depth + 1)?;
                }
            }
            _ => return Err(CborError::Tag),
        }
        Ok(())
    }
}

/// A structure read from deterministic CBOR, with the bytes it was read
/// from. Hashes and signatures use [`Signed::raw`]; the value is never
/// encoded again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed<T> {
    raw: Vec<u8>,
    value: T,
}

impl<T: Serialize + DeserializeOwned> Signed<T> {
    /// Checks and decodes `raw` and keeps it. The value must encode to
    /// exactly `raw` again, so that one value has one encoding and one
    /// hash: a missing `Option` key or an ignored key is refused.
    pub fn decode(raw: Vec<u8>) -> Result<Self, CborError> {
        let value = from_slice(&raw)?;
        if to_vec(&value)? != raw {
            return Err(CborError::NotCanonicalValue);
        }
        Ok(Signed { raw, value })
    }
}

impl<T: Serialize> Signed<T> {
    /// Encodes `value` once, for the writer of the structure.
    pub fn encode(value: T) -> Result<Self, CborError> {
        Ok(Signed {
            raw: to_vec(&value)?,
            value,
        })
    }
}

impl<T> Signed<T> {
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub fn value(&self) -> &T {
        &self.value
    }

    pub fn into_parts(self) -> (Vec<u8>, T) {
        (self.raw, self.value)
    }
}

/// A byte string. A plain `Vec<u8>` goes as a list of integers in CBOR;
/// this goes as one byte string.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bytes(pub Vec<u8>);

impl fmt::Debug for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Bytes({})", hex(&self.0))
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Bytes;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte string")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Bytes, E> {
                Ok(Bytes(v.to_vec()))
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Bytes, E> {
                Ok(Bytes(v))
            }
        }
        d.deserialize_byte_buf(V)
    }
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Bytes from hex (upper or lower case); None for odd length or a
/// character that is not a hex digit.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.chunks(2)
        .map(|p| {
            let d = |c: u8| (c as char).to_digit(16);
            Some((d(p[0])? * 16 + d(p[1])?) as u8)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn refused(hex_bytes: &str) -> CborError {
        check(&unhex(&hex_bytes.replace(' ', "")).unwrap()).unwrap_err()
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(hex(&[0, 0xab, 0xff]), "00abff");
        assert_eq!(unhex("00ABff"), Some(vec![0, 0xab, 0xff]));
        assert_eq!(unhex("abc"), None);
        assert_eq!(unhex("zz"), None);
    }

    #[test]
    fn map_keys_are_sorted_by_encoded_bytes() {
        #[derive(Serialize)]
        struct S {
            zz: u8,
            b: u8,
            aaa: u8,
        }
        // Shorter keys first (their head is smaller), then bytewise.
        let out = to_vec(&S {
            zz: 1,
            b: 2,
            aaa: 3,
        })
        .unwrap();
        assert_eq!(hex(&out), "a3616202627a7a016361616103");
    }

    #[test]
    fn integers_and_lengths_use_the_shortest_form() {
        assert_eq!(hex(&to_vec(&23u64).unwrap()), "17");
        assert_eq!(hex(&to_vec(&24u64).unwrap()), "1818");
        assert_eq!(hex(&to_vec(&256u64).unwrap()), "190100");
        assert_eq!(hex(&to_vec(&u64::MAX).unwrap()), "1bffffffffffffffff");
        assert_eq!(hex(&to_vec(&-1i64).unwrap()), "20");
        assert_eq!(hex(&to_vec(&Bytes(vec![7; 24])).unwrap())[..4], *"5818");
    }

    #[test]
    fn encoder_refuses_floats() {
        assert_eq!(to_vec(&1.5f64), Err(CborError::Float));
        assert_eq!(to_vec(&vec![0.0f32]), Err(CborError::Float));
    }

    #[test]
    fn encoder_refuses_duplicate_keys() {
        let entries = vec![
            (Value::Text("a".into()), Value::Integer(1.into())),
            (Value::Text("a".into()), Value::Integer(2.into())),
        ];
        assert_eq!(to_vec(&Value::Map(entries)), Err(CborError::DuplicateKey));
    }

    #[test]
    fn canonical_bytes_decode() {
        // {"a": 1, "b": [true, null]}
        let ok = unhex("a2616101616282f5f6").unwrap();
        check(&ok).unwrap();
        let v: BTreeMap<String, Value> = from_slice(&ok).unwrap();
        assert_eq!(to_vec(&v).unwrap(), ok);
    }

    #[test]
    fn indefinite_lengths_are_refused() {
        assert_eq!(refused("9f01ff"), CborError::Indefinite); // list
        assert_eq!(refused("bf616101ff"), CborError::Indefinite); // map
        assert_eq!(refused("5f4101ff"), CborError::Indefinite); // bytes
        assert_eq!(refused("7f6161ff"), CborError::Indefinite); // text
    }

    #[test]
    fn unsorted_and_duplicate_keys_are_refused() {
        assert_eq!(refused("a2616201616101"), CborError::UnsortedKeys);
        // "aa" before "b": longer key first is unsorted.
        assert_eq!(refused("a2626161016162 01"), CborError::UnsortedKeys);
        assert_eq!(refused("a2616101616102"), CborError::DuplicateKey);
    }

    #[test]
    fn long_integer_and_length_forms_are_refused() {
        assert_eq!(refused("1817"), CborError::NotShortest);
        assert_eq!(refused("1900ff"), CborError::NotShortest);
        assert_eq!(refused("1a0000ffff"), CborError::NotShortest);
        assert_eq!(refused("1b00000000ffffffff"), CborError::NotShortest);
        assert_eq!(refused("3800"), CborError::NotShortest); // -1 long
        assert_eq!(refused("780161"), CborError::NotShortest); // text length
        assert_eq!(refused("980101"), CborError::NotShortest); // list length
        assert_eq!(refused("b8016161 01"), CborError::NotShortest); // map length
    }

    #[test]
    fn floats_tags_and_other_simple_values_are_refused() {
        assert_eq!(refused("f93c00"), CborError::Float);
        assert_eq!(refused("fa3fc00000"), CborError::Float);
        assert_eq!(refused("fb3ff8000000000000"), CborError::Float);
        assert_eq!(refused("c11a00000001"), CborError::Tag);
        assert_eq!(refused("f7"), CborError::Simple); // undefined
        assert_eq!(refused("f820"), CborError::Simple);
        assert_eq!(refused("1c"), CborError::Reserved);
        assert_eq!(refused("ff"), CborError::Indefinite); // a lone break
    }

    #[test]
    fn truncated_and_trailing_bytes_are_refused() {
        assert_eq!(refused(""), CborError::Truncated);
        assert_eq!(refused("1901"), CborError::Truncated);
        assert_eq!(refused("6261"), CborError::Truncated);
        assert_eq!(refused("1b"), CborError::Truncated);
        assert_eq!(refused("0101"), CborError::TrailingBytes);
        // A byte string longer than the input.
        assert_eq!(refused("5bffffffffffffffff"), CborError::Truncated);
    }

    #[test]
    fn limits_are_checked() {
        let deep = |n: usize| {
            let mut b = vec![0x81; n];
            b.push(0x00);
            b
        };
        check(&deep(MAX_DEPTH)).unwrap();
        assert_eq!(check(&deep(MAX_DEPTH + 1)), Err(CborError::TooDeep));

        let mut long = vec![0x79];
        long.extend_from_slice(&u16::try_from(MAX_STRING + 1).unwrap().to_be_bytes());
        long.extend(std::iter::repeat_n(b'a', MAX_STRING + 1));
        assert_eq!(check(&long), Err(CborError::TooLong));

        let mut many = vec![0x9a];
        many.extend_from_slice(&u32::try_from(MAX_LIST + 1).unwrap().to_be_bytes());
        assert_eq!(check(&many), Err(CborError::TooMany));

        assert_eq!(check(&vec![0; MAX_UPDATE + 1]), Err(CborError::TooLarge));
        assert_eq!(refused("62c328"), CborError::InvalidUtf8);
    }

    #[test]
    fn signed_keeps_its_bytes() {
        let raw = unhex("a2616101616282f5f6").unwrap();
        let s: Signed<BTreeMap<String, Value>> = Signed::decode(raw.clone()).unwrap();
        assert_eq!(s.raw(), raw);
        assert_eq!(s.value().len(), 2);
        assert!(
            Signed::<BTreeMap<String, Value>>::decode(unhex("a2616201616101").unwrap()).is_err()
        );
        // Canonical bytes that decode to a value with another encoding: a
        // key the type ignores, and a missing key of an `Option` field.
        #[derive(Debug, Serialize, Deserialize)]
        struct Loose {
            a: u8,
            b: Option<u8>,
        }
        Signed::<Loose>::decode(unhex("a26161016162f6").unwrap()).unwrap();
        let extra = unhex("a3616101616202616303").unwrap(); // {"a":1,"b":2,"c":3}
        assert_eq!(
            Signed::<Loose>::decode(extra).unwrap_err(),
            CborError::NotCanonicalValue
        );
        let missing = unhex("a1616101").unwrap(); // {"a":1}
        assert_eq!(
            Signed::<Loose>::decode(missing).unwrap_err(),
            CborError::NotCanonicalValue
        );
        let w = Signed::encode(5u8).unwrap();
        assert_eq!(w.into_parts(), (vec![5], 5));
    }
}
