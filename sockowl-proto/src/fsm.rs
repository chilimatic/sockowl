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
//! - Expiry is a date, not a state: after `Resume` or a restore the
//!   caller checks the expiry date again at once and gives `NearExpiry`
//!   or `DatePassed` if it applies. `DatePassed` also starts from Active
//!   for this reason.
//! - A removed word keeps the bit of its state before the removal next
//!   to `REMOVED` ([`REMOVED_FROM`]), and a restore returns there
//!   ([`StateWord::restore`]). Nothing else leaves Removed but a restore
//!   or a recovery. Right after a restore the caller also computes
//!   `DRIFT` and `PENDING_CHANGE` again, because the removal cleared
//!   them.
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
/// Role field: set for a controller, clear for any other member.
pub const CONTROLLER: u32 = 1 << 16;

/// Field masks.
pub const MEMBERSHIP: u32 = 0x0000_01ff;
pub const LIVENESS: u32 = 0x0000_0e00;
pub const FLAGS: u32 = 0x0000_f000;
pub const ROLE: u32 = 0x0001_0000;
/// Bits 17 to 31: must be 0.
pub const RESERVED: u32 = 0xfffe_0000;

/// A member may sign only in one of these membership states, and only
/// without a bit of [`NO_SIGN_FLAGS`] (see [`StateWord::may_sign`]).
pub const SIGN_STATES: u32 = ACTIVE | EXPIRING;
/// Flags that stop signing, for [`SIGN_STATES`] and
/// [`OBJECT_OR_REMOVE_STATES`], but not for vetoes ([`VETO_STATES`]).
/// `RECOVERY_PENDING` is not one of them.
pub const NO_SIGN_FLAGS: u32 = FROZEN;
/// A controller may veto a recovery only in one of these states (see
/// [`StateWord::may_veto`]). Controller words only. `FROZEN` does not
/// stop a veto: recovery outranks the fork rules, and a veto only stops
/// a change. Otherwise whoever holds the recovery key could freeze every
/// controller with a fork, so that nobody can veto.
pub const VETO_STATES: u32 = ACTIVE;
/// States a removed member can be restored to: its state before the
/// removal (see [`StateWord::restore`]). Invited and Pending are not in
/// it; such a member joins again.
pub const RESTORABLE: u32 = ACTIVE | EXPIRING | EXPIRED | SUSPENDED;
/// Membership bits that may stand next to [`REMOVED`]: a removed word
/// keeps the bit of its state before the removal, so that a restore
/// returns there (see [`StateWord::removed_from`]). The rule masks
/// ([`SIGN_STATES`] and the others) apply only to a word without
/// `REMOVED`.
pub const REMOVED_FROM: u32 = MEMBERSHIP & !REMOVED;
/// A controller may sign its objection to its suspension, its own
/// removal, and the removal of another controller only in one of these
/// states, and only without a bit of [`NO_SIGN_FLAGS`] (see
/// [`StateWord::may_object_or_remove`]). A suspended controller signs
/// nothing else. Controller words only; a controller word never has
/// `EXPIRING`.
pub const OBJECT_OR_REMOVE_STATES: u32 = ACTIVE | SUSPENDED;
/// Flags that are forbidden together with [`REMOVED`]. A move to Removed
/// clears them. `FROZEN` and `RECOVERY_PENDING` stay, so a removal does
/// not hide a fork or a recovery. The single membership bit and the
/// single liveness bit are checked by [`forbidden`] on their own.
pub const FORBIDDEN_WITH_REMOVED: u32 = DRIFT | PENDING_CHANGE;
/// Membership states a controller word never has: the Controller table
/// never reaches them.
pub const CONTROLLER_NEVER: u32 = EXPIRING | EXPIRED;
/// Membership states a member word (no [`CONTROLLER`]) never has: the
/// Member table never reaches them.
pub const MEMBER_NEVER: u32 = OBJECTING | DORMANT;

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
    assert!(Role::Controller.bit() == CONTROLLER && ROLE == CONTROLLER);
    assert!(MEMBERSHIP | LIVENESS | FLAGS | ROLE | RESERVED == u32::MAX);
    assert!(MEMBERSHIP & LIVENESS == 0 && (MEMBERSHIP | LIVENESS) & FLAGS == 0);
    assert!((MEMBERSHIP | LIVENESS | FLAGS) & ROLE == 0);
    assert!((MEMBERSHIP | LIVENESS | FLAGS | ROLE) & RESERVED == 0);
    assert!(SIGN_STATES & !MEMBERSHIP == 0 && NO_SIGN_FLAGS & !FLAGS == 0);
    assert!(OBJECT_OR_REMOVE_STATES & !MEMBERSHIP == 0);
    assert!(VETO_STATES & !MEMBERSHIP == 0);
    assert!(RESTORABLE == tables::MEMBER_NEXT[Membership::Removed.index()]);
    assert!(FORBIDDEN_WITH_REMOVED & !FLAGS == 0);
    assert!(MEMBER_NEVER == MEMBERSHIP & !tables::MEMBER_STATES);
    assert!(CONTROLLER_NEVER == MEMBERSHIP & !tables::CONTROLLER_STATES);
};

/// Role of a member, bit 16 of the state word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// Any member that is not a controller: Member machine.
    Member,
    /// A controller: Controller machine.
    Controller,
}

impl Role {
    /// The bit of this role in the state word (0 for a member).
    pub const fn bit(self) -> u32 {
        match self {
            Role::Member => 0,
            Role::Controller => CONTROLLER,
        }
    }
}

const fn one_hot(x: u32) -> bool {
    x != 0 && x & (x - 1) == 0
}

/// Whether `bits` is a forbidden state word: a reserved bit, a
/// membership field that is neither exactly one bit nor [`REMOVED`]
/// plus exactly one bit of [`REMOVED_FROM`], not exactly one liveness
/// bit, [`REMOVED`] with a
/// bit of [`FORBIDDEN_WITH_REMOVED`], a controller word with a bit of
/// [`CONTROLLER_NEVER`], or a member word with a bit of [`MEMBER_NEVER`].
pub const fn forbidden(bits: u32) -> bool {
    let m = bits & MEMBERSHIP;
    bits & RESERVED != 0
        || !(one_hot(m) || (m & REMOVED != 0 && one_hot(m & REMOVED_FROM)))
        || !one_hot(bits & LIVENESS)
        || (bits & REMOVED != 0 && bits & FORBIDDEN_WITH_REMOVED != 0)
        || (bits & CONTROLLER != 0 && bits & CONTROLLER_NEVER != 0)
        || (bits & CONTROLLER == 0 && bits & MEMBER_NEVER != 0)
}

/// The state word of one member. It never holds a forbidden combination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StateWord(u32);

impl StateWord {
    /// A word with no flags. Refused if the role never has this
    /// membership state (see [`forbidden`]).
    pub const fn new(
        role: Role,
        membership: Membership,
        liveness: Liveness,
    ) -> Result<Self, Refused> {
        Self::from_bits(role.bit() | membership.bit() | liveness.bit())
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

    /// The current membership state. A removed word gives Removed.
    pub const fn membership(self) -> Membership {
        if self.0 & REMOVED != 0 {
            Membership::Removed
        } else {
            Membership::ALL[(self.0 & MEMBERSHIP).trailing_zeros() as usize]
        }
    }

    /// For a removed word, the state before the removal, if the word
    /// keeps it (see [`REMOVED_FROM`]).
    pub const fn removed_from(self) -> Option<Membership> {
        let kept = self.0 & REMOVED_FROM;
        if self.0 & REMOVED != 0 && kept != 0 {
            Some(Membership::ALL[kept.trailing_zeros() as usize])
        } else {
            None
        }
    }

    pub const fn liveness(self) -> Liveness {
        Liveness::ALL[((self.0 & LIVENESS) >> 9).trailing_zeros() as usize]
    }

    pub const fn has(self, flag: Flag) -> bool {
        self.0 & flag.bit() != 0
    }

    pub const fn role(self) -> Role {
        if self.0 & CONTROLLER != 0 {
            Role::Controller
        } else {
            Role::Member
        }
    }

    /// Whether the member may sign writes and manifest changes:
    /// membership in [`SIGN_STATES`] and no bit of [`NO_SIGN_FLAGS`].
    /// Vetoes use [`may_veto`](Self::may_veto).
    pub const fn may_sign(self) -> bool {
        self.0 & REMOVED == 0 && self.0 & SIGN_STATES != 0 && self.0 & NO_SIGN_FLAGS == 0
    }

    /// Whether a controller may sign its objection to its suspension, its
    /// own removal, or the removal of another controller: a controller
    /// word, membership in [`OBJECT_OR_REMOVE_STATES`] and no bit of
    /// [`NO_SIGN_FLAGS`]. Use [`may_sign`](Self::may_sign) for anything
    /// else.
    pub const fn may_object_or_remove(self) -> bool {
        self.0 & CONTROLLER != 0
            && self.0 & REMOVED == 0
            && self.0 & OBJECT_OR_REMOVE_STATES != 0
            && self.0 & NO_SIGN_FLAGS == 0
    }

    /// Whether a controller may veto a recovery: a controller word with
    /// membership in [`VETO_STATES`]. `FROZEN` does not stop it (see
    /// [`VETO_STATES`]).
    pub const fn may_veto(self) -> bool {
        self.0 & CONTROLLER != 0 && self.0 & REMOVED == 0 && self.0 & VETO_STATES != 0
    }

    /// Gives a member in Active the controller role (`add-controller`).
    /// Flags and liveness stay. Refused in any other state.
    pub fn promote(self) -> Result<Self, Refused> {
        if self.role() != Role::Member || !matches!(self.membership(), Membership::Active) {
            return Err(Refused);
        }
        Self::from_bits(self.0 | CONTROLLER)
    }

    /// Takes the controller role from a controller in Active. Flags and
    /// liveness stay. Refused in any other state.
    pub fn demote(self) -> Result<Self, Refused> {
        if self.role() != Role::Controller || !matches!(self.membership(), Membership::Active) {
            return Err(Refused);
        }
        Self::from_bits(self.0 & !CONTROLLER)
    }

    /// Restores a removed member to its state before the removal, which
    /// the word keeps ([`removed_from`](Self::removed_from)). Refused for
    /// a controller word, a word that is not Removed or keeps no state,
    /// and a kept state outside [`RESTORABLE`] (Invited and Pending join
    /// again). Flags `FROZEN` and `RECOVERY_PENDING` stay. Right after it
    /// the caller checks the expiry date again and computes `DRIFT` and
    /// `PENDING_CHANGE` again.
    pub fn restore(self) -> Result<Self, Refused> {
        let Some(prev) = self.removed_from() else {
            return Err(Refused);
        };
        let event = match prev {
            Membership::Active => MemberEvent::RestoreActive,
            Membership::Expiring => MemberEvent::RestoreExpiring,
            Membership::Expired => MemberEvent::RestoreExpired,
            Membership::Suspended => MemberEvent::RestoreSuspended,
            _ => return Err(Refused),
        };
        self.on_member(event)
    }

    /// Applies a Member event to the membership field. Refused for a
    /// controller word. A move to Removed clears the flags of
    /// [`FORBIDDEN_WITH_REMOVED`], so removal is never blocked.
    pub fn on_member(self, event: MemberEvent) -> Result<Self, Refused> {
        if self.0 & CONTROLLER != 0 {
            return Err(Refused);
        }
        let to = MemberFsm::transition(self.membership(), event)?;
        self.with_membership(to)
    }

    /// Applies a Controller event to the membership field. Refused for a
    /// word without [`CONTROLLER`]. A move to Removed clears the flags of
    /// [`FORBIDDEN_WITH_REMOVED`], so removal is never blocked.
    pub fn on_controller(self, event: ControllerEvent) -> Result<Self, Refused> {
        if self.0 & CONTROLLER == 0 {
            return Err(Refused);
        }
        let to = ControllerFsm::transition(self.membership(), event)?;
        self.with_membership(to)
    }

    /// Sets the membership field. A move to Removed keeps the old bit and
    /// clears [`FORBIDDEN_WITH_REMOVED`]. A move out of Removed goes only
    /// to the kept state.
    fn with_membership(self, to: Membership) -> Result<Self, Refused> {
        let old = self.0 & MEMBERSHIP;
        let mut bits = self.0 & !MEMBERSHIP | to.bit();
        if to.bit() == REMOVED {
            bits = (bits | old) & !FORBIDDEN_WITH_REMOVED;
        } else if old & REMOVED != 0 && old & REMOVED_FROM != to.bit() {
            return Err(Refused);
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

/// Marker: the controller is active. It may sign and veto; a frozen one
/// may only veto.
#[derive(Debug)]
pub struct Active;
/// Marker: the controller is suspended and may sign only its objection
/// or a controller removal, and only when not frozen.
#[derive(Debug)]
pub struct Suspended;
/// Marker: the controller is dormant and cannot sign.
#[derive(Debug)]
pub struct Dormant;

impl sealed::Sealed for Active {}
impl sealed::Sealed for Suspended {}
impl sealed::Sealed for Dormant {}
impl ControllerState for Active {
    const STATE: Membership = Membership::Active;
}
impl ControllerState for Suspended {
    const STATE: Membership = Membership::Suspended;
}
impl ControllerState for Dormant {
    const STATE: Membership = Membership::Dormant;
}

/// A controller whose membership state is known at compile time.
///
/// Only `Controller<Active>` has [`sign`](Controller::sign) and
/// [`veto_permit`](Controller::veto_permit). `Controller<Active>` and
/// `Controller<Suspended>` have
/// [`object_or_remove_permit`](Controller::object_or_remove_permit).
/// The permits that `FROZEN` stops return `Result`; the veto permit does
/// not (see [`VETO_STATES`]).
///
/// ```
/// use sockowl_proto::fsm::{Active, Controller, Liveness, Membership, Role, StateWord};
/// let word = StateWord::new(Role::Controller, Membership::Active, Liveness::Online).unwrap();
/// let _permit = Controller::<Active>::new(word).unwrap().sign().unwrap();
/// ```
///
/// A dormant controller cannot sign; this does not compile:
///
/// ```compile_fail
/// use sockowl_proto::fsm::{Controller, Dormant, Liveness, Membership, Role, StateWord};
/// let word = StateWord::new(Role::Controller, Membership::Dormant, Liveness::Offline).unwrap();
/// let _permit = Controller::<Dormant>::new(word).unwrap().sign();
/// ```
///
/// Nor can a suspended controller sign anything but an objection or a
/// controller removal:
///
/// ```compile_fail
/// use sockowl_proto::fsm::{Controller, Liveness, Membership, Role, StateWord, Suspended};
/// let word = StateWord::new(Role::Controller, Membership::Suspended, Liveness::Online).unwrap();
/// let _permit = Controller::<Suspended>::new(word).unwrap().sign();
/// ```
#[derive(Debug)]
pub struct Controller<S: ControllerState> {
    word: StateWord,
    _state: PhantomData<S>,
}

impl<S: ControllerState> Controller<S> {
    /// Checks the runtime word: it must have [`CONTROLLER`] and its
    /// membership must be `S`. Flags are checked by each permit.
    pub fn new(word: StateWord) -> Result<Self, Refused> {
        if word.role() == Role::Controller && word.membership() == S::STATE {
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
    /// A permit to sign writes and manifest changes. Code that signs for
    /// a controller takes one, so only an active controller can sign.
    /// Refused while the controller is frozen.
    pub fn sign(&self) -> Result<SignPermit, Refused> {
        if self.word.may_sign() {
            Ok(SignPermit { _private: () })
        } else {
            Err(Refused)
        }
    }

    /// A permit to sign an objection or a controller removal. Refused
    /// while the controller is frozen.
    pub fn object_or_remove_permit(&self) -> Result<ObjectOrRemovePermit, Refused> {
        object_or_remove(self.word)
    }

    /// A permit to veto a recovery. Also given while the controller is
    /// frozen: recovery outranks the fork rules, and a veto only stops a
    /// change (see [`VETO_STATES`]).
    pub fn veto_permit(&self) -> VetoPermit {
        VetoPermit { _private: () }
    }
}

impl Controller<Suspended> {
    /// A permit to sign its objection, its own removal, or the removal
    /// of another controller; nothing else. Refused while frozen.
    pub fn object_or_remove_permit(&self) -> Result<ObjectOrRemovePermit, Refused> {
        object_or_remove(self.word)
    }
}

fn object_or_remove(word: StateWord) -> Result<ObjectOrRemovePermit, Refused> {
    if word.may_object_or_remove() {
        Ok(ObjectOrRemovePermit { _private: () })
    } else {
        Err(Refused)
    }
}

/// Proof that the controller was active and not frozen when the permit
/// was made. See [`Controller::sign`].
#[derive(Debug)]
pub struct SignPermit {
    _private: (),
}

/// Proof that the controller was active or suspended, and not frozen,
/// when the permit was made. Code that signs an objection or a
/// controller removal takes one. See
/// [`Controller::object_or_remove_permit`].
#[derive(Debug)]
pub struct ObjectOrRemovePermit {
    _private: (),
}

/// Proof that the controller was active, frozen or not, when the permit
/// was made. Code that signs a veto takes one. See
/// [`Controller::veto_permit`].
#[derive(Debug)]
pub struct VetoPermit {
    _private: (),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Debug;

    const NAMED_BITS: [(&str, u32); 17] = [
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
        ("CONTROLLER", CONTROLLER),
    ];

    /// Every word with no reserved bit; [`forbidden`] sorts them.
    fn all_words() -> impl Iterator<Item = u32> {
        0..=(MEMBERSHIP | LIVENESS | FLAGS | ROLE)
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
            ("field", "ROLE", ROLE),
            ("field", "RESERVED", RESERVED),
            ("field", "REMOVED_FROM", REMOVED_FROM),
            ("rule", "SIGN_STATES", SIGN_STATES),
            ("rule", "NO_SIGN_FLAGS", NO_SIGN_FLAGS),
            ("rule", "OBJECT_OR_REMOVE_STATES", OBJECT_OR_REMOVE_STATES),
            ("rule", "VETO_STATES", VETO_STATES),
            ("rule", "RESTORABLE", RESTORABLE),
            ("forbidden", "RESERVED", RESERVED),
            ("forbidden", "REMOVED_WITH", FORBIDDEN_WITH_REMOVED),
            ("forbidden", "CONTROLLER_NEVER", CONTROLLER_NEVER),
            ("forbidden", "MEMBER_NEVER", MEMBER_NEVER),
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
        // Per role, 7 membership states are allowed (9 minus MEMBER_NEVER
        // or CONTROLLER_NEVER): 6 that are not Removed, and Removed.
        // - Not removed: 6 x 3 liveness x 16 flag sets = 288.
        // - Removed, alone or with one of the 6 kept states (7 fields):
        //   7 x 3 liveness x 4 flag sets (no DRIFT, no PENDING_CHANGE)
        //   = 84.
        // 288 + 84 = 372 per role, 744 for both roles.
        assert_eq!(valid, 2 * (6 * 3 * 16 + 7 * 3 * 4));
        assert_eq!(valid, 744);
        assert!(!forbidden(REMOVED | INVITED | ONLINE));
        assert!(!forbidden(CONTROLLER | REMOVED | DORMANT | ONLINE));
        assert!(forbidden(REMOVED | ACTIVE | PENDING | ONLINE));
        assert!(forbidden(REMOVED | DORMANT | ONLINE));
        assert!(forbidden(CONTROLLER | REMOVED | EXPIRED | ONLINE));
        assert!(forbidden(CONTROLLER | EXPIRING | ONLINE));
        assert!(forbidden(CONTROLLER | EXPIRED | ONLINE));
        assert!(!forbidden(EXPIRED | ONLINE));
        assert!(forbidden(OBJECTING | ONLINE));
        assert!(forbidden(DORMANT | ONLINE));
        assert!(!forbidden(CONTROLLER | DORMANT | ONLINE));
        let ok = ACTIVE | ONLINE | DRIFT;
        assert!(!forbidden(ok));
        assert!(!forbidden(ok | CONTROLLER));
        assert!(forbidden(ok | 1 << 17));
        assert!(forbidden(ok | 1 << 31));
        assert!(forbidden(ok | PENDING));
        assert!(forbidden(ok | OFFLINE));
        assert!(forbidden(ok & !ACTIVE));
        assert!(forbidden(ok & !ONLINE));
        assert!(forbidden(REMOVED | ONLINE | DRIFT));
        assert!(forbidden(REMOVED | ONLINE | PENDING_CHANGE));
        assert!(!forbidden(REMOVED | OFFLINE));
        assert!(!forbidden(REMOVED | OFFLINE | FROZEN | RECOVERY_PENDING));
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
            let kept = w.removed_from().map_or(0, Membership::bit);
            assert_eq!(
                w.role().bit() | w.membership().bit() | kept | w.liveness().bit() | flags,
                bits
            );
            let sign_state = matches!(w.membership(), Membership::Active | Membership::Expiring);
            assert_eq!(w.may_sign(), sign_state && !w.has(Flag::Frozen));
        }
    }

    #[test]
    fn recovery_pending_does_not_stop_signing() {
        let w = StateWord::new(Role::Controller, Membership::Active, Liveness::Online).unwrap();
        assert!(w.may_sign());
        assert!(w.with_flag(Flag::RecoveryPending, true).unwrap().may_sign());
        assert!(!w.with_flag(Flag::Frozen, true).unwrap().may_sign());
        for m in [
            Membership::Suspended,
            Membership::Removed,
            Membership::Dormant,
        ] {
            let w = StateWord::new(Role::Controller, m, Liveness::Online).unwrap();
            assert!(!w.may_sign());
        }
    }

    #[test]
    fn suspended_controllers_object_or_remove_only() {
        for bits in all_words().filter(|b| !forbidden(*b)) {
            let w = StateWord::from_bits(bits).unwrap();
            let want = w.role() == Role::Controller
                && matches!(w.membership(), Membership::Active | Membership::Suspended)
                && !w.has(Flag::Frozen);
            assert_eq!(w.may_object_or_remove(), want, "{w:?}");
        }
        let suspended =
            StateWord::new(Role::Controller, Membership::Suspended, Liveness::Online).unwrap();
        assert!(!suspended.may_sign());
        assert!(suspended.may_object_or_remove());
        let member = StateWord::new(Role::Member, Membership::Suspended, Liveness::Online).unwrap();
        assert!(!member.may_object_or_remove());
        let c = Controller::<Suspended>::new(suspended).unwrap();
        assert!(c.object_or_remove_permit().is_ok());
        let frozen = suspended.with_flag(Flag::Frozen, true).unwrap();
        assert!(!frozen.may_object_or_remove());
        let c = Controller::<Suspended>::new(frozen).unwrap();
        assert_eq!(c.object_or_remove_permit().unwrap_err(), Refused);
    }

    #[test]
    fn frozen_controllers_still_veto() {
        for bits in all_words().filter(|b| !forbidden(*b)) {
            let w = StateWord::from_bits(bits).unwrap();
            let want = w.role() == Role::Controller && w.membership() == Membership::Active;
            assert_eq!(w.may_veto(), want, "{w:?}");
        }
        let active =
            StateWord::new(Role::Controller, Membership::Active, Liveness::Online).unwrap();
        let frozen = active.with_flag(Flag::Frozen, true).unwrap();
        assert!(frozen.may_veto() && !frozen.may_sign() && !frozen.may_object_or_remove());
        let c = Controller::<Active>::new(frozen).unwrap();
        let _veto: VetoPermit = c.veto_permit();
        assert_eq!(c.sign().unwrap_err(), Refused);
        assert_eq!(c.object_or_remove_permit().unwrap_err(), Refused);
        let c = Controller::<Active>::new(active).unwrap();
        assert!(c.sign().is_ok() && c.object_or_remove_permit().is_ok());
        let member = StateWord::new(Role::Member, Membership::Active, Liveness::Online).unwrap();
        assert!(!member.may_veto());
        for m in [
            Membership::Suspended,
            Membership::Dormant,
            Membership::Objecting,
        ] {
            let w = StateWord::new(Role::Controller, m, Liveness::Online).unwrap();
            assert!(!w.may_veto(), "{m:?}");
        }
    }

    #[test]
    fn promote_and_demote_only_from_active() {
        for bits in all_words().filter(|b| !forbidden(*b)) {
            let w = StateWord::from_bits(bits).unwrap();
            let active = w.membership() == Membership::Active;
            match w.role() {
                Role::Member => {
                    assert_eq!(w.demote(), Err(Refused));
                    if active {
                        let c = w.promote().unwrap();
                        assert_eq!(c.bits(), bits | CONTROLLER);
                        assert_eq!(c.demote(), Ok(w));
                    } else {
                        assert_eq!(w.promote(), Err(Refused), "{w:?}");
                    }
                }
                Role::Controller => {
                    assert_eq!(w.promote(), Err(Refused));
                    if active {
                        let m = w.demote().unwrap();
                        assert_eq!(m.bits(), bits & !CONTROLLER);
                        assert_eq!(m.promote(), Ok(w));
                    } else {
                        assert_eq!(w.demote(), Err(Refused), "{w:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn restore_returns_to_the_state_before_the_removal() {
        use Membership as M;
        for &before in Membership::ALL {
            let Ok(w) = StateWord::new(Role::Member, before, Liveness::Online) else {
                continue;
            };
            let Ok(removed) = w.on_member(MemberEvent::Remove) else {
                continue;
            };
            assert_eq!(removed.membership(), M::Removed);
            assert_eq!(removed.removed_from(), Some(before));
            let got = removed.restore();
            if RESTORABLE & before.bit() != 0 {
                assert_eq!(got, Ok(w), "{before:?}");
            } else {
                assert_eq!(got, Err(Refused), "{before:?}");
            }
            // No restore event leads anywhere but the kept state.
            for e in [
                MemberEvent::RestoreActive,
                MemberEvent::RestoreExpiring,
                MemberEvent::RestoreExpired,
                MemberEvent::RestoreSuspended,
            ] {
                if let Ok(next) = removed.on_member(e) {
                    assert_eq!(next, w, "{before:?} {e:?}");
                }
            }
        }
        let invited = StateWord::new(Role::Member, M::Invited, Liveness::Online).unwrap();
        let removed = invited.on_member(MemberEvent::Remove).unwrap();
        assert_eq!(removed.bits(), REMOVED | INVITED | ONLINE);
        assert_eq!(removed.restore(), Err(Refused));
        assert_eq!(removed.on_member(MemberEvent::RestoreActive), Err(Refused));
        let suspended = StateWord::new(Role::Member, M::Suspended, Liveness::Online).unwrap();
        let removed = suspended.on_member(MemberEvent::Remove).unwrap();
        assert_eq!(removed.restore(), Ok(suspended));
        let expired = StateWord::new(Role::Member, M::Expired, Liveness::Online).unwrap();
        let removed = expired.on_member(MemberEvent::Remove).unwrap();
        assert_eq!(removed.restore(), Ok(expired));
        // Only a removed word that keeps its state is restored.
        assert_eq!(expired.restore(), Err(Refused));
        let bare = StateWord::new(Role::Member, M::Removed, Liveness::Online).unwrap();
        assert_eq!(bare.removed_from(), None);
        assert_eq!(bare.restore(), Err(Refused));
        // A crafted word that keeps Invited cannot restore.
        let crafted = StateWord::from_bits(REMOVED | INVITED | OFFLINE).unwrap();
        assert_eq!(crafted.restore(), Err(Refused));
        // A removed word never signs, also when it keeps Active.
        let kept_active = StateWord::from_bits(CONTROLLER | REMOVED | ACTIVE | ONLINE).unwrap();
        assert!(!kept_active.may_sign() && !kept_active.may_veto());
        assert!(!kept_active.may_object_or_remove());
        assert_eq!(kept_active.demote(), Err(Refused));
    }

    #[test]
    fn expiry_is_checked_again_after_resume() {
        let w = StateWord::new(Role::Member, Membership::Suspended, Liveness::Online).unwrap();
        let w = w.on_member(MemberEvent::Resume).unwrap();
        let w = w.on_member(MemberEvent::DatePassed).unwrap();
        assert_eq!(w.membership(), Membership::Expired);
    }

    #[test]
    fn new_refuses_a_forbidden_word() {
        use Membership as M;
        for (role, m) in [
            (Role::Controller, M::Expiring),
            (Role::Controller, M::Expired),
            (Role::Member, M::Objecting),
            (Role::Member, M::Dormant),
        ] {
            assert_eq!(StateWord::new(role, m, Liveness::Online), Err(Refused));
        }
        for role in [Role::Member, Role::Controller] {
            for &m in Membership::ALL {
                for &l in Liveness::ALL {
                    let made = StateWord::new(role, m, l);
                    let bits = role.bit() | m.bit() | l.bit();
                    assert_eq!(made.is_ok(), !forbidden(bits));
                }
            }
        }
    }

    #[test]
    fn the_role_picks_the_machine() {
        for bits in all_words().filter(|b| !forbidden(*b)) {
            let w = StateWord::from_bits(bits).unwrap();
            match w.role() {
                Role::Controller => {
                    for e in MemberEvent::ALL {
                        assert_eq!(w.on_member(*e), Err(Refused), "{w:?} {e:?}");
                    }
                }
                Role::Member => {
                    for e in ControllerEvent::ALL {
                        assert_eq!(w.on_controller(*e), Err(Refused), "{w:?} {e:?}");
                    }
                }
            }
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
                        field | FORBIDDEN_WITH_REMOVED
                    } else {
                        field
                    };
                    assert_eq!(word.bits() & !field, next.bits() & !field, "{e:?}");
                    if next.membership() == Membership::Removed
                        && word.membership() != Membership::Removed
                    {
                        assert_eq!(next.removed_from(), Some(word.membership()));
                    }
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

    fn with_all_flags(role: Role) -> StateWord {
        Flag::ALL
            .iter()
            .try_fold(
                StateWord::new(role, Membership::Active, Liveness::Sleeping).unwrap(),
                |w, f| w.with_flag(*f, true),
            )
            .unwrap()
    }

    #[test]
    fn removal_keeps_fork_and_recovery_flags() {
        let kept = FROZEN | RECOVERY_PENDING;
        let member = with_all_flags(Role::Member);
        assert_eq!(member.bits() & FLAGS, FLAGS);
        let removed = member.on_member(MemberEvent::Remove).unwrap();
        assert_eq!(removed.bits(), REMOVED | ACTIVE | SLEEPING | kept);
        // A removed word still refuses DRIFT and PENDING_CHANGE.
        assert_eq!(removed.with_flag(Flag::Drift, true), Err(Refused));
        assert_eq!(removed.with_flag(Flag::PendingChange, true), Err(Refused));
        // A restored member is still frozen and cannot sign.
        let restored = removed.restore().unwrap();
        assert_eq!(restored.bits(), ACTIVE | SLEEPING | kept);
        assert!(!restored.may_sign());

        let controller = with_all_flags(Role::Controller);
        let removed = controller.on_controller(ControllerEvent::Remove).unwrap();
        assert_eq!(
            removed.bits(),
            CONTROLLER | REMOVED | ACTIVE | SLEEPING | kept
        );
        // A removed controller is never restored.
        assert_eq!(removed.on_controller(ControllerEvent::Join), Err(Refused));
        assert_eq!(removed.restore(), Err(Refused));
    }

    #[test]
    fn controller_typestate_checks_the_word() {
        let active =
            StateWord::new(Role::Controller, Membership::Active, Liveness::Online).unwrap();
        let dormant = active.on_controller(ControllerEvent::GoDormant).unwrap();
        let member = StateWord::new(Role::Member, Membership::Active, Liveness::Online).unwrap();
        assert_eq!(Controller::<Active>::new(member).unwrap_err(), Refused);
        let frozen = active.with_flag(Flag::Frozen, true).unwrap();
        assert!(Controller::<Active>::new(frozen).is_ok());
        let recovery = active.with_flag(Flag::RecoveryPending, true).unwrap();
        let c = Controller::<Active>::new(recovery).unwrap();
        assert!(c.sign().is_ok());
        assert!(Controller::<Active>::new(active).is_ok());
        assert_eq!(Controller::<Active>::new(dormant).unwrap_err(), Refused);
        assert_eq!(Controller::<Dormant>::new(active).unwrap_err(), Refused);
        let c = Controller::<Dormant>::new(dormant).unwrap();
        assert_eq!(c.word(), dormant);
        assert!(!c.word().may_sign());
    }
}
