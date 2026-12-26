//! Finds string fields that are not a [`RawStr`] (tests only).
//!
//! Design "Untrusted data", layer 1: every string in a wire struct is a
//! `RawStr`. [`plain_strings`] serializes a sample with a serializer that
//! records the path of each string or char it meets outside a `RawStr`.
//! Byte strings (packets) are binary data and pass. A `RawStr` announces itself as a newtype struct named
//! [`RAW_STR`]; JSON writes only its inner value, so the bytes on the
//! wire do not show the difference.
//!
//! The serializer says it is not human-readable, so addresses and times
//! write numbers, not text. The check only sees the fields a sample sets:
//! samples set every field (see `golden`), including `Some` for each
//! `Option` and at least one item in each list and map.
//!
//! [`RawStr`]: crate::RawStr

use crate::rawstr::RAW_STR;
use serde::ser::{self, Serialize};
use std::fmt;

/// The paths of all strings in `value` that are not a `RawStr`.
pub(crate) fn plain_strings<T: Serialize>(value: &T) -> Vec<String> {
    let mut p = Probe {
        path: vec![],
        found: vec![],
    };
    value.serialize(&mut p).expect("probe never fails");
    p.found
}

struct Probe {
    path: Vec<String>,
    found: Vec<String>,
}

#[derive(Debug)]
struct Never;

impl fmt::Display for Never {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("never")
    }
}

impl std::error::Error for Never {}

impl ser::Error for Never {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Never
    }
}

impl Probe {
    fn plain(&mut self) -> Result<(), Never> {
        self.found.push(self.path.join("."));
        Ok(())
    }

    fn at<T: Serialize + ?Sized>(&mut self, part: String, v: &T) -> Result<(), Never> {
        self.path.push(part);
        v.serialize(&mut *self)?;
        self.path.pop();
        Ok(())
    }
}

macro_rules! fine {
    ($($f:ident: $t:ty),*) => {$(
        fn $f(self, _: $t) -> Result<(), Never> {
            Ok(())
        }
    )*};
}

impl ser::Serializer for &mut Probe {
    type Ok = ();
    type Error = Never;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fine!(serialize_bool: bool, serialize_i8: i8, serialize_i16: i16, serialize_i32: i32,
        serialize_i64: i64, serialize_u8: u8, serialize_u16: u16, serialize_u32: u32,
        serialize_u64: u64, serialize_f32: f32, serialize_f64: f64);

    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_char(self, _: char) -> Result<(), Never> {
        self.plain()
    }

    fn serialize_str(self, _: &str) -> Result<(), Never> {
        self.plain()
    }

    /// Binary data (packets) is never shown as text.
    fn serialize_bytes(self, _: &[u8]) -> Result<(), Never> {
        Ok(())
    }

    fn serialize_none(self) -> Result<(), Never> {
        Ok(())
    }

    fn serialize_some<T: Serialize + ?Sized>(self, v: &T) -> Result<(), Never> {
        v.serialize(self)
    }

    fn serialize_unit(self) -> Result<(), Never> {
        Ok(())
    }

    fn serialize_unit_struct(self, _: &'static str) -> Result<(), Never> {
        Ok(())
    }

    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), Never> {
        Ok(())
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        v: &T,
    ) -> Result<(), Never> {
        if name == RAW_STR {
            return Ok(());
        }
        v.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        v: &T,
    ) -> Result<(), Never> {
        self.at(variant.to_string(), v)
    }

    fn serialize_seq(self, _: Option<usize>) -> Result<Self, Never> {
        self.path.push("[]".into());
        Ok(self)
    }

    fn serialize_tuple(self, _: usize) -> Result<Self, Never> {
        self.path.push("()".into());
        Ok(self)
    }

    fn serialize_tuple_struct(self, name: &'static str, _: usize) -> Result<Self, Never> {
        self.path.push(name.into());
        Ok(self)
    }

    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<Self, Never> {
        self.path.push(variant.into());
        Ok(self)
    }

    fn serialize_map(self, _: Option<usize>) -> Result<Self, Never> {
        self.path.push("{}".into());
        Ok(self)
    }

    fn serialize_struct(self, name: &'static str, _: usize) -> Result<Self, Never> {
        self.path.push(name.into());
        Ok(self)
    }

    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<Self, Never> {
        self.path.push(variant.into());
        Ok(self)
    }
}

macro_rules! compound {
    ($($tr:ident $f:ident),*) => {$(
        impl ser::$tr for &mut Probe {
            type Ok = ();
            type Error = Never;

            fn $f<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), Never> {
                v.serialize(&mut **self)
            }

            fn end(self) -> Result<(), Never> {
                self.path.pop();
                Ok(())
            }
        }
    )*};
}

compound!(SerializeSeq serialize_element, SerializeTuple serialize_element,
    SerializeTupleStruct serialize_field, SerializeTupleVariant serialize_field);

impl ser::SerializeMap for &mut Probe {
    type Ok = ();
    type Error = Never;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, k: &T) -> Result<(), Never> {
        self.at("key".into(), k)
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), Never> {
        v.serialize(&mut **self)
    }

    fn end(self) -> Result<(), Never> {
        self.path.pop();
        Ok(())
    }
}

macro_rules! fields {
    ($($tr:ident),*) => {$(
        impl ser::$tr for &mut Probe {
            type Ok = ();
            type Error = Never;

            fn serialize_field<T: Serialize + ?Sized>(
                &mut self,
                key: &'static str,
                v: &T,
            ) -> Result<(), Never> {
                self.at(key.into(), v)
            }

            fn end(self) -> Result<(), Never> {
                self.path.pop();
                Ok(())
            }
        }
    )*};
}

fields!(SerializeStruct, SerializeStructVariant);

#[cfg(test)]
mod tests {
    use super::plain_strings;
    use crate::RawStr;
    use serde::Serialize;

    #[derive(Serialize)]
    struct Mixed {
        ok: RawStr,
        list: Vec<(u8, String)>,
        inner: Option<Inner>,
    }

    #[derive(Serialize)]
    enum Inner {
        Name { text: String, raw: RawStr },
    }

    #[test]
    fn finds_plain_strings_and_skips_raw_ones() {
        let m = Mixed {
            ok: "a".into(),
            list: vec![(1, "b".into())],
            inner: Some(Inner::Name {
                text: "c".into(),
                raw: "d".into(),
            }),
        };
        assert_eq!(
            plain_strings(&m),
            ["Mixed.list.[].()", "Mixed.inner.Name.text"]
        );
    }
}
