//! State machines: typestate inside Rust, bit masks at the boundaries.
//!
//! Every stateful thing in the fleet is a small state machine with an
//! explicit table (see "State machines, transactions and invariants" in
//! `docs/MULTIHOST.md`). Nothing changes state outside its one
//! transition function, and an illegal transition is refused, never
//! repaired.
//!
//! - A state is one bit in a `u32`. Each machine has a `const` table
//!   `NEXT` with one mask per state: `allowed = NEXT[from.index()] &
//!   to.bit() != 0`. One lookup and one AND, no loops, so the same check
//!   fits the eBPF verifier.
//! - Each event of a machine has one target state and a mask of the
//!   states it starts from. [`Machine::transition`] checks both masks and
//!   returns the target or [`Refused`]. Guards that need more than the
//!   state (who signed, how much time passed) are checked by the caller
//!   before it gives the event.
//! - The membership, liveness and flag fields of one member share one
//!   [`StateWord`]. After every change of the word the forbidden masks
//!   are checked ([`forbidden`]); a hit refuses the change.
//! - A writer that gets [`Refused`] writes no event. A reader that finds
//!   an event whose transition is refused treats the stream as corrupt:
//!   red problem, the stream stops at that event.
//!
//! The bit layout of the state word is a wire format, kept in the golden
//! file `testdata/state-word/v1`.

use std::fmt;
use std::marker::PhantomData;

/// Declares an enum of states (with a bit each) or of events.
///
/// `states` variants get `bit() = 1 << (shift + index)`, so the bits of a
/// word field are the bits of the state word.
macro_rules! fsm_enum {
    (@common $(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $v:ident),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum $name {
            $($(#[$vm])* $v),+
        }

        impl $name {
            /// Every value, in index order.
            pub const ALL: &'static [$name] = &[$($name::$v),+];
            /// How many values there are.
            pub const COUNT: usize = $name::ALL.len();

            /// Position in [`Self::ALL`] and in the tables.
            pub const fn index(self) -> usize {
                self as usize
            }
        }
    };
    (states $(#[$m:meta])* $name:ident, shift $shift:expr, { $($body:tt)+ }) => {
        fsm_enum!(@common $(#[$m])* $name { $($body)+ });

        impl $name {
            /// The bit of this state.
            pub const fn bit(self) -> u32 {
                1 << ($shift + self as u32)
            }
        }
    };
    (events $(#[$m:meta])* $name:ident { $($body:tt)+ }) => {
        fsm_enum!(@common $(#[$m])* $name { $($body)+ });
    };
}

pub mod tables;

pub use tables::{
    ControllerEvent, ControllerFsm, LivenessEvent, LivenessFsm, MemberEvent, MemberFsm,
    ProposalEvent, ProposalFsm, ProposalState, RecoveryEvent, RecoveryFsm, RecoveryState,
    WriteEvent, WriteFsm, WriteState,
};

/// A transition that the table does not allow, or a state word with a
/// forbidden combination of bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("transition refused")
    }
}

impl std::error::Error for Refused {}

/// One state machine: its states, events and `const` tables.
pub trait Machine {
    type State: Copy + Eq + fmt::Debug + 'static;
    type Event: Copy + Eq + fmt::Debug + 'static;

    /// Every state, in index order.
    const STATES: &'static [Self::State];
    /// Every event, in index order.
    const EVENTS: &'static [Self::Event];
    /// The bits of the states this machine uses.
    const MASK: u32;
    /// Per state (by index): the bits of the states it may go to.
    const NEXT: &'static [u32];
    /// Per event (by index): the bits of the states it starts from.
    const EVENT_FROM: &'static [u32];
    /// Per event (by index): the state it goes to.
    const EVENT_TO: &'static [Self::State];

    fn index(state: Self::State) -> usize;
    fn bit(state: Self::State) -> u32;
    fn event_index(event: Self::Event) -> usize;

    /// The state after `event`, or [`Refused`]. Table lookups only.
    fn transition(from: Self::State, event: Self::Event) -> Result<Self::State, Refused> {
        let e = Self::event_index(event);
        let to = Self::EVENT_TO[e];
        let ok = Self::EVENT_FROM[e] & Self::bit(from) != 0
            && Self::NEXT[Self::index(from)] & Self::bit(to) != 0
            && Self::bit(to) & !Self::MASK == 0;
        if ok { Ok(to) } else { Err(Refused) }
    }
}

fsm_enum!(states
    /// Membership field of the state word, bits 0 to 8. Used by the
    /// Member and the Controller machine.
    Membership, shift 0, {
        Invited,
        Pending,
        Active,
        Expiring,
        Expired,
        Suspended,
        Removed,
        Objecting,
        Dormant,
    }
);

fsm_enum!(states
    /// Liveness field of the state word, bits 9 to 11.
    Liveness, shift 9, {
        Online,
        Offline,
        Sleeping,
    }
);

fsm_enum!(states
    /// Flags of the state word, bits 12 to 15. Each is on or off.
    Flag, shift 12, {
        Drift,
        PendingChange,
        /// A fork was found.
        Frozen,
        RecoveryPending,
    }
);

pub const INVITED: u32 = 1 << 0;
pub const PENDING: u32 = 1 << 1;
pub const ACTIVE: u32 = 1 << 2;
pub const EXPIRING: u32 = 1 << 3;
pub const EXPIRED: u32 = 1 << 4;
pub const SUSPENDED: u32 = 1 << 5;
pub const REMOVED: u32 = 1 << 6;
pub const OBJECTING: u32 = 1 << 7;
pub const DORMANT: u32 = 1 << 8;
pub const ONLINE: u32 = 1 << 9;
pub const OFFLINE: u32 = 1 << 10;
pub const SLEEPING: u32 = 1 << 11;
pub const DRIFT: u32 = 1 << 12;
pub const PENDING_CHANGE: u32 = 1 << 13;
pub const FROZEN: u32 = 1 << 14;
pub const RECOVERY_PENDING: u32 = 1 << 15;

/// Field masks.
pub const MEMBERSHIP: u32 = 0x0000_01ff;
pub const LIVENESS: u32 = 0x0000_0e00;
pub const FLAGS: u32 = 0x0000_f000;
/// Bits 16 to 31: must be 0.
pub const RESERVED: u32 = 0xffff_0000;

/// A member with any of these bits cannot sign.
pub const NO_SIGN: u32 = SUSPENDED | DORMANT | REMOVED;
/// Bits that are forbidden together with [`REMOVED`]. The single
/// membership bit and the single liveness bit are checked by
/// [`forbidden`] on their own.
pub const FORBIDDEN_WITH_REMOVED: u32 = FLAGS;

const _: () = {
    assert!(Membership::Invited.bit() == INVITED);
    assert!(Membership::Pending.bit() == PENDING);
    assert!(Membership::Active.bit() == ACTIVE);
    assert!(Membership::Expiring.bit() == EXPIRING);
    assert!(Membership::Expired.bit() == EXPIRED);
    assert!(Membership::Suspended.bit() == SUSPENDED);
    assert!(Membership::Removed.bit() == REMOVED);
    assert!(Membership::Objecting.bit() == OBJECTING);
    assert!(Membership::Dormant.bit() == DORMANT);
    assert!(Liveness::Online.bit() == ONLINE);
    assert!(Liveness::Offline.bit() == OFFLINE);
    assert!(Liveness::Sleeping.bit() == SLEEPING);
    assert!(Flag::Drift.bit() == DRIFT);
    assert!(Flag::PendingChange.bit() == PENDING_CHANGE);
    assert!(Flag::Frozen.bit() == FROZEN);
    assert!(Flag::RecoveryPending.bit() == RECOVERY_PENDING);
    assert!(MEMBERSHIP == (1 << Membership::COUNT) - 1);
    assert!(LIVENESS == ((1 << Liveness::COUNT) - 1) << 9);
    assert!(FLAGS == ((1 << Flag::COUNT) - 1) << 12);
    assert!(MEMBERSHIP | LIVENESS | FLAGS | RESERVED == u32::MAX);
    assert!(MEMBERSHIP & LIVENESS == 0 && (MEMBERSHIP | LIVENESS) & FLAGS == 0);
    assert!((MEMBERSHIP | LIVENESS | FLAGS) & RESERVED == 0);
    assert!(ACTIVE & NO_SIGN == 0);
};

const fn one_hot(x: u32) -> bool {
    x != 0 && x & (x - 1) == 0
}

/// Whether `bits` is a forbidden state word: a reserved bit, not exactly
/// one membership bit, not exactly one liveness bit, or [`REMOVED`] with
/// a bit of [`FORBIDDEN_WITH_REMOVED`].
pub const fn forbidden(bits: u32) -> bool {
    bits & RESERVED != 0
        || !one_hot(bits & MEMBERSHIP)
        || !one_hot(bits & LIVENESS)
        || (bits & REMOVED != 0 && bits & FORBIDDEN_WITH_REMOVED != 0)
}

/// The state word of one member. It never holds a forbidden combination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StateWord(u32);

impl StateWord {
    /// A word with no flags.
    pub const fn new(membership: Membership, liveness: Liveness) -> Self {
        StateWord(membership.bit() | liveness.bit())
    }

    /// Reads a word from the wire or from storage.
    pub const fn from_bits(bits: u32) -> Result<Self, Refused> {
        if forbidden(bits) {
            Err(Refused)
        } else {
            Ok(StateWord(bits))
        }
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn membership(self) -> Membership {
        Membership::ALL[(self.0 & MEMBERSHIP).trailing_zeros() as usize]
    }

    pub const fn liveness(self) -> Liveness {
        Liveness::ALL[((self.0 & LIVENESS) >> 9).trailing_zeros() as usize]
    }

    pub const fn has(self, flag: Flag) -> bool {
        self.0 & flag.bit() != 0
    }

    /// Whether the member may sign (see [`NO_SIGN`]).
    pub const fn may_sign(self) -> bool {
        self.0 & NO_SIGN == 0
    }

    /// Applies a Member event to the membership field. A move to
    /// Removed clears all flags, so removal is never blocked.
    pub fn on_member(self, event: MemberEvent) -> Result<Self, Refused> {
        let to = MemberFsm::transition(self.membership(), event)?;
        self.with_membership(to)
    }

    /// Applies a Controller event to the membership field. A move to
    /// Removed clears all flags, so removal is never blocked.
    pub fn on_controller(self, event: ControllerEvent) -> Result<Self, Refused> {
        let to = ControllerFsm::transition(self.membership(), event)?;
        self.with_membership(to)
    }

    fn with_membership(self, to: Membership) -> Result<Self, Refused> {
        let mut bits = self.0 & !MEMBERSHIP | to.bit();
        if to.bit() == REMOVED {
            bits &= !FLAGS;
        }
        Self::from_bits(bits)
    }

    /// Applies a Liveness event to the liveness field. Membership and
    /// flags stay as they are.
    pub fn on_liveness(self, event: LivenessEvent) -> Result<Self, Refused> {
        let to = LivenessFsm::transition(self.liveness(), event)?;
        Self::from_bits(self.0 & !LIVENESS | to.bit())
    }

    /// Sets or clears one flag.
    pub fn with_flag(self, flag: Flag, on: bool) -> Result<Self, Refused> {
        let bits = if on {
            self.0 | flag.bit()
        } else {
            self.0 & !flag.bit()
        };
        Self::from_bits(bits)
    }
}

mod sealed {
    pub trait Sealed {}
}

/// A membership state that [`Controller`] can be typed with.
pub trait ControllerState: sealed::Sealed {
    const STATE: Membership;
}

/// Marker: the controller is active and may sign.
#[derive(Debug)]
pub struct Active;
/// Marker: the controller is dormant and cannot sign.
#[derive(Debug)]
pub struct Dormant;

impl sealed::Sealed for Active {}
impl sealed::Sealed for Dormant {}
impl ControllerState for Active {
    const STATE: Membership = Membership::Active;
}
impl ControllerState for Dormant {
    const STATE: Membership = Membership::Dormant;
}

/// A controller whose membership state is known at compile time.
///
/// Only `Controller<Active>` has [`sign`](Controller::sign):
///
/// ```
/// use sockowl_proto::fsm::{Active, Controller, Liveness, Membership, StateWord};
/// let word = StateWord::new(Membership::Active, Liveness::Online);
/// let _permit = Controller::<Active>::new(word).unwrap().sign();
/// ```
///
/// A dormant controller cannot sign; this does not compile:
///
/// ```compile_fail
/// use sockowl_proto::fsm::{Controller, Dormant, Liveness, Membership, StateWord};
/// let word = StateWord::new(Membership::Dormant, Liveness::Offline);
/// let _permit = Controller::<Dormant>::new(word).unwrap().sign();
/// ```
#[derive(Debug)]
pub struct Controller<S: ControllerState> {
    word: StateWord,
    _state: PhantomData<S>,
}

impl<S: ControllerState> Controller<S> {
    /// Checks the runtime word: its membership must be `S`.
    pub fn new(word: StateWord) -> Result<Self, Refused> {
        if word.membership() == S::STATE {
            Ok(Controller {
                word,
                _state: PhantomData,
            })
        } else {
            Err(Refused)
        }
    }

    pub fn word(&self) -> StateWord {
        self.word
    }
}

impl Controller<Active> {
    /// A permit to sign. Code that signs for a controller takes one, so
    /// only an active controller can sign.
    pub fn sign(&self) -> SignPermit {
        SignPermit { _private: () }
    }
}

/// Proof that the controller was active when the permit was made. See
/// [`Controller::sign`].
#[derive(Debug)]
pub struct SignPermit {
    _private: (),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Debug;

    const NAMED_BITS: [(&str, u32); 16] = [
        ("INVITED", INVITED),
        ("PENDING", PENDING),
        ("ACTIVE", ACTIVE),
        ("EXPIRING", EXPIRING),
        ("EXPIRED", EXPIRED),
        ("SUSPENDED", SUSPENDED),
        ("REMOVED", REMOVED),
        ("OBJECTING", OBJECTING),
        ("DORMANT", DORMANT),
        ("ONLINE", ONLINE),
        ("OFFLINE", OFFLINE),
        ("SLEEPING", SLEEPING),
        ("DRIFT", DRIFT),
        ("PENDING_CHANGE", PENDING_CHANGE),
        ("FROZEN", FROZEN),
        ("RECOVERY_PENDING", RECOVERY_PENDING),
    ];

    /// Every word with no reserved bit; [`forbidden`] sorts them.
    fn all_words() -> impl Iterator<Item = u32> {
        0..=(MEMBERSHIP | LIVENESS | FLAGS)
    }

    #[test]
    fn layout_matches_its_golden_file() {
        let mut text = String::from("# sockowl state word v1: NAME bit\n");
        for (name, bit) in NAMED_BITS {
            assert!(one_hot(bit), "{name}");
            text += &format!("{name} {}\n", bit.trailing_zeros());
        }
        for (kind, name, mask) in [
            ("field", "MEMBERSHIP", MEMBERSHIP),
            ("field", "LIVENESS", LIVENESS),
            ("field", "FLAGS", FLAGS),
            ("field", "RESERVED", RESERVED),
            ("rule", "NO_SIGN", NO_SIGN),
            ("forbidden", "RESERVED", RESERVED),
            ("forbidden", "REMOVED_WITH", FORBIDDEN_WITH_REMOVED),
        ] {
            text += &format!("{kind} {name} 0x{mask:08x}\n");
        }
        crate::golden::fixed_file("state-word", "v1", text.as_bytes()).unwrap();
    }

    #[test]
    fn every_used_bit_has_one_name() {
        let used = NAMED_BITS.iter().fold(0, |acc, (_, b)| {
            assert_eq!(acc & b, 0);
            acc | b
        });
        assert_eq!(used, !RESERVED);
    }

    #[test]
    fn forbidden_words() {
        let valid = all_words().filter(|b| !forbidden(*b)).count();
        // 9 membership x 3 liveness x 16 flag sets, minus REMOVED with a flag.
        assert_eq!(valid, 9 * 3 * 16 - 3 * 15);
        let ok = ACTIVE | ONLINE | DRIFT;
        assert!(!forbidden(ok));
        assert!(forbidden(ok | 1 << 16));
        assert!(forbidden(ok | 1 << 31));
        assert!(forbidden(ok | PENDING));
        assert!(forbidden(ok | OFFLINE));
        assert!(forbidden(ok & !ACTIVE));
        assert!(forbidden(ok & !ONLINE));
        assert!(forbidden(REMOVED | ONLINE | DRIFT));
        assert!(!forbidden(REMOVED | OFFLINE));
        assert_eq!(StateWord::from_bits(ok | 1 << 20), Err(Refused));
    }

    #[test]
    fn fields_read_back() {
        for bits in all_words().filter(|b| !forbidden(*b)) {
            let w = StateWord::from_bits(bits).unwrap();
            let flags = Flag::ALL
                .iter()
                .filter(|f| w.has(**f))
                .fold(0, |acc, f| acc | f.bit());
            assert_eq!(w.membership().bit() | w.liveness().bit() | flags, bits);
            assert_eq!(w.may_sign(), bits & NO_SIGN == 0);
        }
    }

    /// Runs `events` on every valid word. Each result is not forbidden,
    /// and only the field `field` may change; a move to Removed also
    /// clears the flags.
    fn word_events<E: Copy + Debug>(
        events: &[E],
        field: u32,
        apply: impl Fn(StateWord, E) -> Result<StateWord, Refused>,
    ) -> usize {
        let mut changed = 0;
        for bits in all_words().filter(|b| !forbidden(*b)) {
            let word = StateWord::from_bits(bits).unwrap();
            for &e in events {
                if let Ok(next) = apply(word, e) {
                    assert!(!forbidden(next.bits()), "{word:?} --{e:?}--> {next:?}");
                    let field = if next.membership() == Membership::Removed {
                        field | FLAGS
                    } else {
                        field
                    };
                    assert_eq!(word.bits() & !field, next.bits() & !field, "{e:?}");
                    changed += 1;
                }
            }
        }
        changed
    }

    #[test]
    fn word_events_never_reach_a_forbidden_word() {
        assert!(word_events(MemberEvent::ALL, MEMBERSHIP, StateWord::on_member) > 0);
        assert!(word_events(ControllerEvent::ALL, MEMBERSHIP, StateWord::on_controller) > 0);
        assert!(word_events(LivenessEvent::ALL, LIVENESS, StateWord::on_liveness) > 0);
        let flag_events: Vec<(Flag, bool)> = Flag::ALL
            .iter()
            .flat_map(|f| [(*f, true), (*f, false)])
            .collect();
        assert!(word_events(&flag_events, FLAGS, |w, (f, on)| w.with_flag(f, on)) > 0);
    }

    #[test]
    fn removal_clears_every_flag() {
        let all_flags = Flag::ALL
            .iter()
            .try_fold(
                StateWord::new(Membership::Active, Liveness::Sleeping),
                |w, f| w.with_flag(*f, true),
            )
            .unwrap();
        assert_eq!(all_flags.bits() & FLAGS, FLAGS);
        let removed = all_flags.on_member(MemberEvent::Remove).unwrap();
        assert_eq!(removed.bits(), REMOVED | SLEEPING);
        let removed = all_flags.on_controller(ControllerEvent::Remove).unwrap();
        assert_eq!(removed.bits(), REMOVED | SLEEPING);
        // A removed word still refuses any flag.
        assert_eq!(removed.with_flag(Flag::Frozen, true), Err(Refused));
        assert_eq!(
            removed.on_member(MemberEvent::Restore).unwrap().bits(),
            ACTIVE | SLEEPING
        );
        assert_eq!(removed.on_controller(ControllerEvent::Join), Err(Refused));
    }

    #[test]
    fn controller_typestate_checks_the_word() {
        let active = StateWord::new(Membership::Active, Liveness::Online);
        let dormant = active.on_controller(ControllerEvent::GoDormant).unwrap();
        assert!(Controller::<Active>::new(active).is_ok());
        assert_eq!(Controller::<Active>::new(dormant).unwrap_err(), Refused);
        assert_eq!(Controller::<Dormant>::new(active).unwrap_err(), Refused);
        let c = Controller::<Dormant>::new(dormant).unwrap();
        assert_eq!(c.word(), dormant);
        assert!(!c.word().may_sign());
    }
}
