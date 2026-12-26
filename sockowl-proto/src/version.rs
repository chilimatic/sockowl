//! Type names, versions and upcasters.

/// A type that goes on the wire or into a stored event.
///
/// `TYPE` names the type, for example `sockowl/local/request`. `VERSION`
/// starts at 1 and only grows. A version number is never reused and the
/// meaning of a released version never changes. A change that is more
/// than new fields or a new reading of a field gets a new `TYPE`.
pub trait Versioned {
    const TYPE: &'static str;
    const VERSION: u16;
}

/// Why an old version cannot become the next one: the old value lacks
/// something the new version needs and no default may stand in for it
/// (for example the binding of an answer to its question).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub &'static str);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Refused {}

/// One step from version N to version N+1 of the same type.
///
/// The function is pure: no I/O, no clock, no random values. Stored bytes
/// are never rewritten; the upcast happens in memory only. Most steps
/// always succeed; a step returns [`Refused`] for an old value that has no
/// meaning in the new version.
pub trait Upcast: Versioned {
    type Next: Versioned;
    fn upcast(self) -> Result<Self::Next, Refused>;
}

/// Any version of a type, brought to the current version.
///
/// Use [`versions!`](crate::versions) to implement it for a chain of
/// versions. `Current` is the newest version struct. A message family
/// (for example all local requests) can add its own in-memory enum on
/// top, with a `From` for each current struct.
pub trait ToCurrent {
    type Current;
    fn to_current(self) -> Result<Self::Current, Refused>;
}

/// Implements [`ToCurrent`] for a chain of versions of one type.
///
/// List the versions from the oldest to the current one. Each older
/// version must implement [`Upcast`] to the next one in the list, and all
/// must have the same `TYPE`.
///
/// ```
/// use sockowl_proto::{versions, Refused, Upcast, Versioned, ToCurrent};
///
/// struct PingV1 { n: u8 }
/// struct PingV2 { n: u16 }
/// impl Versioned for PingV1 { const TYPE: &'static str = "doc/ping"; const VERSION: u16 = 1; }
/// impl Versioned for PingV2 { const TYPE: &'static str = "doc/ping"; const VERSION: u16 = 2; }
/// impl Upcast for PingV1 {
///     type Next = PingV2;
///     fn upcast(self) -> Result<PingV2, Refused> { Ok(PingV2 { n: self.n.into() }) }
/// }
/// versions!(PingV1 => PingV2);
///
/// assert_eq!(PingV1 { n: 7 }.to_current().unwrap().n, 7);
/// ```
///
/// A chain that does not start at 1 does not compile:
///
/// ```compile_fail
/// use sockowl_proto::{versions, Versioned};
/// struct PingV2;
/// impl Versioned for PingV2 { const TYPE: &'static str = "doc/ping"; const VERSION: u16 = 2; }
/// versions!(PingV2);
/// ```
///
/// Nor does a step that skips a version or changes the type name:
///
/// ```compile_fail
/// use sockowl_proto::{versions, Refused, Upcast, Versioned};
/// struct PingV1;
/// struct PongV2;
/// impl Versioned for PingV1 { const TYPE: &'static str = "doc/ping"; const VERSION: u16 = 1; }
/// impl Versioned for PongV2 { const TYPE: &'static str = "doc/pong"; const VERSION: u16 = 2; }
/// impl Upcast for PingV1 { type Next = PongV2; fn upcast(self) -> Result<PongV2, Refused> { Ok(PongV2) } }
/// versions!(PingV1 => PongV2);
/// ```
///
/// ```compile_fail
/// use sockowl_proto::{versions, Refused, Upcast, Versioned};
/// struct PingV1;
/// struct PingV3;
/// impl Versioned for PingV1 { const TYPE: &'static str = "doc/ping"; const VERSION: u16 = 1; }
/// impl Versioned for PingV3 { const TYPE: &'static str = "doc/ping"; const VERSION: u16 = 3; }
/// impl Upcast for PingV1 { type Next = PingV3; fn upcast(self) -> Result<PingV3, Refused> { Ok(PingV3) } }
/// versions!(PingV1 => PingV3);
/// ```
#[macro_export]
macro_rules! versions {
    ($current:ty) => {
        impl $crate::version::ToCurrent for $current {
            type Current = $current;
            fn to_current(self) -> Result<$current, $crate::version::Refused> {
                Ok(self)
            }
        }
        const _: () = $crate::version::check_first(<$current as $crate::version::Versioned>::VERSION);
    };
    ($first:ty => $($rest:ty)=>+) => {
        const _: () = $crate::version::check_first(<$first as $crate::version::Versioned>::VERSION);
        $crate::versions!(@chain $first => $($rest)=>+);
    };
    (@chain $current:ty) => {
        impl $crate::version::ToCurrent for $current {
            type Current = $current;
            fn to_current(self) -> Result<$current, $crate::version::Refused> {
                Ok(self)
            }
        }
    };
    (@chain $old:ty => $next:ty $(=> $rest:ty)*) => {
        const _: () = $crate::version::check_step(
            <$old as $crate::version::Versioned>::TYPE,
            <$old as $crate::version::Versioned>::VERSION,
            <$next as $crate::version::Versioned>::TYPE,
            <$next as $crate::version::Versioned>::VERSION,
        );
        const _: fn($old) -> Result<$next, $crate::version::Refused> =
            <$old as $crate::version::Upcast>::upcast;
        impl $crate::version::ToCurrent for $old {
            type Current = <$next as $crate::version::ToCurrent>::Current;
            fn to_current(self) -> Result<Self::Current, $crate::version::Refused> {
                $crate::version::ToCurrent::to_current($crate::version::Upcast::upcast(self)?)
            }
        }
        $crate::versions!(@chain $next $(=> $rest)*);
    };
}

/// Compile-time check used by [`versions!`]: a chain starts at version 1.
#[doc(hidden)]
pub const fn check_first(version: u16) {
    assert!(version == 1, "a version chain starts at version 1");
}

/// Compile-time check used by [`versions!`]: one step keeps the type name
/// and raises the version by exactly one.
#[doc(hidden)]
pub const fn check_step(old_type: &str, old: u16, new_type: &str, new: u16) {
    assert!(
        same(old_type, new_type),
        "all versions in a chain must have the same TYPE"
    );
    assert!(
        old.checked_add(1).is_some() && old + 1 == new,
        "each step raises the version by one"
    );
}

const fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    struct AV1(u8);
    struct AV2(u16);
    struct AV3(u32, bool);
    impl Versioned for AV1 {
        const TYPE: &'static str = "test/a";
        const VERSION: u16 = 1;
    }
    impl Versioned for AV2 {
        const TYPE: &'static str = "test/a";
        const VERSION: u16 = 2;
    }
    impl Versioned for AV3 {
        const TYPE: &'static str = "test/a";
        const VERSION: u16 = 3;
    }
    impl Upcast for AV1 {
        type Next = AV2;
        fn upcast(self) -> Result<AV2, Refused> {
            if self.0 == 0 {
                return Err(Refused("zero has no version 2"));
            }
            Ok(AV2(self.0.into()))
        }
    }
    impl Upcast for AV2 {
        type Next = AV3;
        fn upcast(self) -> Result<AV3, Refused> {
            Ok(AV3(self.0.into(), false))
        }
    }
    crate::versions!(AV1 => AV2 => AV3);

    struct Single;
    impl Versioned for Single {
        const TYPE: &'static str = "test/single";
        const VERSION: u16 = 1;
    }
    crate::versions!(Single);

    #[test]
    fn upcasters_chain_to_the_current_version() {
        let AV3(n, flag) = AV1(200).to_current().unwrap();
        assert_eq!((n, flag), (200, false));
        let AV3(n, _) = AV2(60_000).to_current().unwrap();
        assert_eq!(n, 60_000);
        let AV3(n, flag) = AV3(7, true).to_current().unwrap();
        assert_eq!((n, flag), (7, true));
        let Single = Single.to_current().unwrap();
    }

    #[test]
    fn a_refused_step_ends_the_chain() {
        assert_eq!(
            AV1(0).to_current().err(),
            Some(Refused("zero has no version 2"))
        );
        // A later version of the same value is not affected.
        assert!(AV2(0).to_current().is_ok());
    }

    #[test]
    fn names_are_compared_by_bytes() {
        assert!(same("sockowl/a", "sockowl/a"));
        assert!(!same("sockowl/a", "sockowl/b"));
        assert!(!same("sockowl/a", "sockowl/ab"));
    }
}
