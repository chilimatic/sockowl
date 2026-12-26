//! Transition tables of every machine, from "The machines" and
//! "Transactions: small and local" in `docs/MULTIHOST.md`.
//!
//! Each machine has a `NEXT` table (per state, the states it may go to)
//! and per event a start mask and a target. Every edge of an event is in
//! `NEXT`, and every edge in `NEXT` has an event; the tests check both.

use super::{
    ACTIVE, DORMANT, EXPIRED, EXPIRING, INVITED, LIVENESS, Liveness, Machine, Membership,
    OBJECTING, OFFLINE, ONLINE, PENDING, REMOVED, SLEEPING, SUSPENDED,
};

/// Implements [`Machine`] for one machine with its tables.
macro_rules! machine {
    ($fsm:ident, $state:ident, $event:ident, mask $mask:expr, next $next:expr, from $from:expr, to $to:expr) => {
        impl Machine for $fsm {
            type State = $state;
            type Event = $event;
            const STATES: &'static [$state] = $state::ALL;
            const EVENTS: &'static [$event] = $event::ALL;
            const MASK: u32 = $mask;
            const NEXT: &'static [u32] = &$next;
            const EVENT_FROM: &'static [u32] = &$from;
            const EVENT_TO: &'static [$state] = &$to;

            fn index(state: $state) -> usize {
                state.index()
            }
            fn bit(state: $state) -> u32 {
                state.bit()
            }
            fn event_index(event: $event) -> usize {
                event.index()
            }
        }
    };
}

// Member -------------------------------------------------------------

/// The Member machine. States: [`Membership`] without `Objecting` and
/// `Dormant`.
#[derive(Debug)]
pub struct MemberFsm;

pub const MEMBER_STATES: u32 =
    INVITED | PENDING | ACTIVE | EXPIRING | EXPIRED | SUSPENDED | REMOVED;

pub const MEMBER_NEXT: [u32; Membership::COUNT] = [
    /* Invited   */ PENDING | REMOVED,
    /* Pending   */ ACTIVE | REMOVED,
    /* Active    */ EXPIRING | EXPIRED | SUSPENDED | REMOVED,
    /* Expiring  */ ACTIVE | EXPIRED | SUSPENDED | REMOVED,
    /* Expired   */ ACTIVE | REMOVED,
    /* Suspended */ ACTIVE | PENDING | REMOVED,
    /* Removed   */ ACTIVE | EXPIRING | EXPIRED | SUSPENDED,
    /* Objecting */ 0,
    /* Dormant   */ 0,
];

fsm_enum!(events
    /// Events of the Member machine.
    MemberEvent {
        /// Join, code compared, controller signed.
        Join,
        /// All active controllers signed.
        Approve,
        /// Less than 14 days left.
        NearExpiry,
        /// Renewal signed (by all active controllers when expired).
        Renew,
        /// The expiry date passed. Also from Active: after a Resume or a
        /// restore the caller checks the date again at once.
        DatePassed,
        /// Binding changed, same key with two bindings, or controller
        /// suspended.
        Suspend,
        /// Controller confirms, new binding signed, or 48 h passed.
        Resume,
        /// Registers again with new keys.
        Reregister,
        /// `fleet remove`, by a person.
        Remove,
        /// Restore within 24 h, by all active controllers, to the state
        /// before the removal. Use [`StateWord::restore`](super::StateWord::restore),
        /// which picks one of the four restore events.
        RestoreActive,
        RestoreExpiring,
        RestoreExpired,
        RestoreSuspended,
    }
);

pub const MEMBER_EVENT_FROM: [u32; MemberEvent::COUNT] = [
    /* Join       */ INVITED,
    /* Approve    */ PENDING,
    /* NearExpiry */ ACTIVE,
    /* Renew      */ EXPIRING | EXPIRED,
    /* DatePassed */ ACTIVE | EXPIRING,
    /* Suspend    */ ACTIVE | EXPIRING,
    /* Resume     */ SUSPENDED,
    /* Reregister */ SUSPENDED,
    /* Remove     */ MEMBER_STATES & !REMOVED,
    /* RestoreActive    */ REMOVED,
    /* RestoreExpiring  */ REMOVED,
    /* RestoreExpired   */ REMOVED,
    /* RestoreSuspended */ REMOVED,
];

pub const MEMBER_EVENT_TO: [Membership; MemberEvent::COUNT] = [
    Membership::Pending,
    Membership::Active,
    Membership::Expiring,
    Membership::Active,
    Membership::Expired,
    Membership::Suspended,
    Membership::Active,
    Membership::Pending,
    Membership::Removed,
    Membership::Active,
    Membership::Expiring,
    Membership::Expired,
    Membership::Suspended,
];

machine!(MemberFsm, Membership, MemberEvent, mask MEMBER_STATES, next MEMBER_NEXT,
    from MEMBER_EVENT_FROM, to MEMBER_EVENT_TO);

// Controller ---------------------------------------------------------

/// The Controller machine, on top of Member. It replaces the Member
/// transitions from Active, Suspended and Removed; a controller never
/// takes Expiring, Expired or the restore.
#[derive(Debug)]
pub struct ControllerFsm;

pub const CONTROLLER_STATES: u32 =
    INVITED | PENDING | ACTIVE | SUSPENDED | REMOVED | OBJECTING | DORMANT;

pub const CONTROLLER_NEXT: [u32; Membership::COUNT] = [
    /* Invited   */ PENDING | REMOVED,
    /* Pending   */ ACTIVE | REMOVED,
    /* Active    */ SUSPENDED | DORMANT | OBJECTING | REMOVED,
    /* Expiring  */ 0,
    /* Expired   */ 0,
    /* Suspended */ ACTIVE | SUSPENDED | OBJECTING | PENDING | REMOVED,
    /* Removed   */ 0,
    /* Objecting */ ACTIVE | REMOVED,
    /* Dormant   */ ACTIVE | PENDING | REMOVED,
];

fsm_enum!(events
    /// Events of the Controller machine.
    ControllerEvent {
        /// Join, code compared, controller signed.
        Join,
        /// All active controllers signed.
        Approve,
        /// Suspended by another controller, by an equivocation proof, or
        /// by a frozen member instead of a controller removal. From
        /// Suspended it is a self-edge: the controller stays suspended.
        /// Not from Dormant: a suspension ends after 48 h, and only a
        /// reactivation with new keys brings a dormant controller back.
        /// The caller treats a frozen member's removal of a dormant
        /// controller as a no-op.
        Suspend,
        /// 48 h passed without an objection.
        Resume,
        /// The suspended controller objects; its suspender objects too.
        Object,
        /// No attestation for 30 days.
        GoDormant,
        /// Within 180 days: sync, new keys, all active controllers
        /// confirm.
        Reactivate,
        /// Registers again with new keys, or as a new controller after
        /// 180 days dormant.
        Reregister,
        /// `fleet remove`: its own removal, or by others between 24 h and
        /// 48 h of a suspension.
        Remove,
        /// A recovery makes a suspended, objecting or dormant controller
        /// active again.
        RecoveryRestore,
        /// A recovery removes the controller.
        RecoveryRemove,
    }
);

pub const CONTROLLER_EVENT_FROM: [u32; ControllerEvent::COUNT] = [
    /* Join            */ INVITED,
    /* Approve         */ PENDING,
    /* Suspend         */ ACTIVE | SUSPENDED,
    /* Resume          */ SUSPENDED,
    /* Object          */ ACTIVE | SUSPENDED,
    /* GoDormant       */ ACTIVE,
    /* Reactivate      */ DORMANT,
    /* Reregister      */ SUSPENDED | DORMANT,
    /* Remove          */ INVITED | PENDING | ACTIVE | SUSPENDED | DORMANT,
    /* RecoveryRestore */ SUSPENDED | OBJECTING | DORMANT,
    /* RecoveryRemove  */ ACTIVE | SUSPENDED | OBJECTING | DORMANT,
];

pub const CONTROLLER_EVENT_TO: [Membership; ControllerEvent::COUNT] = [
    Membership::Pending,
    Membership::Active,
    Membership::Suspended,
    Membership::Active,
    Membership::Objecting,
    Membership::Dormant,
    Membership::Active,
    Membership::Pending,
    Membership::Removed,
    Membership::Active,
    Membership::Removed,
];

machine!(ControllerFsm, Membership, ControllerEvent, mask CONTROLLER_STATES,
    next CONTROLLER_NEXT, from CONTROLLER_EVENT_FROM, to CONTROLLER_EVENT_TO);

// Liveness -----------------------------------------------------------

/// The Liveness machine: any state to any other. It never changes
/// membership.
#[derive(Debug)]
pub struct LivenessFsm;

pub const LIVENESS_NEXT: [u32; Liveness::COUNT] = [
    /* Online   */ OFFLINE | SLEEPING,
    /* Offline  */ ONLINE | SLEEPING,
    /* Sleeping */ ONLINE | OFFLINE,
];

fsm_enum!(events
    /// Events of the Liveness machine.
    LivenessEvent {
        /// Session up, data arrives.
        SessionUp,
        /// No data for 10 s.
        Timeout,
        /// The expected offline time ended.
        ExpectedOfflineEnded,
        /// Going to sleep, or marked expected offline.
        Sleep,
    }
);

pub const LIVENESS_EVENT_FROM: [u32; LivenessEvent::COUNT] = [
    /* SessionUp            */ OFFLINE | SLEEPING,
    /* Timeout              */ ONLINE,
    /* ExpectedOfflineEnded */ SLEEPING,
    /* Sleep                */ ONLINE | OFFLINE,
];

pub const LIVENESS_EVENT_TO: [Liveness; LivenessEvent::COUNT] = [
    Liveness::Online,
    Liveness::Offline,
    Liveness::Offline,
    Liveness::Sleeping,
];

machine!(LivenessFsm, Liveness, LivenessEvent, mask LIVENESS, next LIVENESS_NEXT,
    from LIVENESS_EVENT_FROM, to LIVENESS_EVENT_TO);

// Proposal -----------------------------------------------------------

fsm_enum!(states
    /// States of a proposal. Not part of the state word.
    ProposalState, shift 0, {
        Draft,
        Signed,
        Collecting,
        Ready,
        Applied,
        Rebased,
        Expired,
        Refused,
    }
);

/// The Proposal machine.
#[derive(Debug)]
pub struct ProposalFsm;

const fn p(s: ProposalState) -> u32 {
    s.bit()
}

pub const PROPOSAL_NEXT: [u32; ProposalState::COUNT] = [
    /* Draft      */ p(ProposalState::Signed),
    /* Signed     */ p(ProposalState::Collecting),
    /* Collecting */
    p(ProposalState::Ready)
        | p(ProposalState::Rebased)
        | p(ProposalState::Expired)
        | p(ProposalState::Refused),
    /* Ready      */ p(ProposalState::Applied) | p(ProposalState::Refused),
    /* Applied    */ 0,
    /* Rebased    */ p(ProposalState::Collecting) | p(ProposalState::Refused),
    /* Expired    */ 0,
    /* Refused    */ 0,
];

fsm_enum!(events
    /// Events of the Proposal machine.
    ProposalEvent {
        Sign,
        /// Sent out to collect signatures.
        Publish,
        /// Enough signatures.
        Complete,
        /// The base changed while collecting.
        Rebase,
        /// Collecting again after a rebase.
        Recollect,
        Expire,
        Refuse,
        Apply,
    }
);

pub const PROPOSAL_EVENT_FROM: [u32; ProposalEvent::COUNT] = [
    /* Sign      */ p(ProposalState::Draft),
    /* Publish   */ p(ProposalState::Signed),
    /* Complete  */ p(ProposalState::Collecting),
    /* Rebase    */ p(ProposalState::Collecting),
    /* Recollect */ p(ProposalState::Rebased),
    /* Expire    */ p(ProposalState::Collecting),
    /* Refuse    */
    p(ProposalState::Collecting) | p(ProposalState::Rebased) | p(ProposalState::Ready),
    /* Apply     */ p(ProposalState::Ready),
];

pub const PROPOSAL_EVENT_TO: [ProposalState; ProposalEvent::COUNT] = [
    ProposalState::Signed,
    ProposalState::Collecting,
    ProposalState::Ready,
    ProposalState::Rebased,
    ProposalState::Collecting,
    ProposalState::Expired,
    ProposalState::Refused,
    ProposalState::Applied,
];

machine!(ProposalFsm, ProposalState, ProposalEvent,
    mask (1 << ProposalState::COUNT) - 1, next PROPOSAL_NEXT,
    from PROPOSAL_EVENT_FROM, to PROPOSAL_EVENT_TO);

// Recovery -----------------------------------------------------------

fsm_enum!(states
    /// States of a recovery. Not part of the state word.
    RecoveryState, shift 0, {
        Started,
        Waiting,
        Vetoed,
        Applied,
    }
);

/// The Recovery machine.
#[derive(Debug)]
pub struct RecoveryFsm;

pub const RECOVERY_NEXT: [u32; RecoveryState::COUNT] = [
    /* Started */ RecoveryState::Waiting.bit(),
    /* Waiting */ RecoveryState::Vetoed.bit() | RecoveryState::Applied.bit(),
    /* Vetoed  */ 0,
    /* Applied */ 0,
];

fsm_enum!(events
    /// Events of the Recovery machine.
    RecoveryEvent {
        /// The time lock starts.
        Wait,
        /// An active controller vetoes.
        Veto,
        /// 72 h passed without a veto.
        Apply,
    }
);

pub const RECOVERY_EVENT_FROM: [u32; RecoveryEvent::COUNT] = [
    /* Wait  */ RecoveryState::Started.bit(),
    /* Veto  */ RecoveryState::Waiting.bit(),
    /* Apply */ RecoveryState::Waiting.bit(),
];

pub const RECOVERY_EVENT_TO: [RecoveryState; RecoveryEvent::COUNT] = [
    RecoveryState::Waiting,
    RecoveryState::Vetoed,
    RecoveryState::Applied,
];

machine!(RecoveryFsm, RecoveryState, RecoveryEvent,
    mask (1 << RecoveryState::COUNT) - 1, next RECOVERY_NEXT,
    from RECOVERY_EVENT_FROM, to RECOVERY_EVENT_TO);

// Write transaction --------------------------------------------------

fsm_enum!(states
    /// States of the write transaction on a host. Not part of the state
    /// word.
    WriteState, shift 0, {
        Received,
        Verified,
        Prepared,
        Committed,
        Applied,
        /// A kernel map write failed after the commit.
        Stuck,
        Saved,
        Acked,
        Refused,
        Conflict,
    }
);

/// The write transaction machine.
#[derive(Debug)]
pub struct WriteFsm;

const fn w(s: WriteState) -> u32 {
    s.bit()
}

pub const WRITE_NEXT: [u32; WriteState::COUNT] = [
    /* Received  */ w(WriteState::Verified) | w(WriteState::Refused),
    /* Verified  */ w(WriteState::Prepared) | w(WriteState::Refused),
    /* Prepared  */ w(WriteState::Committed) | w(WriteState::Conflict),
    /* Committed */ w(WriteState::Applied) | w(WriteState::Stuck),
    /* Applied   */ w(WriteState::Saved),
    /* Stuck     */ w(WriteState::Applied),
    /* Saved     */ w(WriteState::Acked),
    /* Acked     */ 0,
    /* Refused   */ 0,
    /* Conflict  */ 0,
];

fsm_enum!(events
    /// Events of the write transaction.
    WriteEvent {
        /// Signatures, role, class, hash, head, nonce and expiry are ok.
        Verify,
        /// The new table is built and checked in memory.
        Prepare,
        /// Lock, `base_rev` equal, event appended and synced.
        Commit,
        /// Inactive half written, `CFG_ACTIVE` flipped, unlocked; also
        /// a retry from the fold that succeeds.
        Apply,
        /// The kernel map write failed.
        MapWriteFailed,
        /// `rules.toml` written from the fold.
        Save,
        /// Answered `applied` with the new revision.
        Ack,
        /// A check failed or the table is invalid.
        Refuse,
        /// `base_rev` changed.
        Conflict,
    }
);

pub const WRITE_EVENT_FROM: [u32; WriteEvent::COUNT] = [
    /* Verify         */ w(WriteState::Received),
    /* Prepare        */ w(WriteState::Verified),
    /* Commit         */ w(WriteState::Prepared),
    /* Apply          */ w(WriteState::Committed) | w(WriteState::Stuck),
    /* MapWriteFailed */ w(WriteState::Committed),
    /* Save           */ w(WriteState::Applied),
    /* Ack            */ w(WriteState::Saved),
    /* Refuse         */ w(WriteState::Received) | w(WriteState::Verified),
    /* Conflict       */ w(WriteState::Prepared),
];

pub const WRITE_EVENT_TO: [WriteState; WriteEvent::COUNT] = [
    WriteState::Verified,
    WriteState::Prepared,
    WriteState::Committed,
    WriteState::Applied,
    WriteState::Stuck,
    WriteState::Saved,
    WriteState::Acked,
    WriteState::Refused,
    WriteState::Conflict,
];

machine!(WriteFsm, WriteState, WriteEvent,
    mask (1 << WriteState::COUNT) - 1, next WRITE_NEXT,
    from WRITE_EVENT_FROM, to WRITE_EVENT_TO);

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs every state times every event. Each result is `Refused` or an
    /// edge of `design`; `NEXT` is exactly `design`; every edge of
    /// `design` has an event. States missing from `design` have no edges.
    fn exhaustive<M: Machine>(design: &[(M::State, &[M::State])]) -> usize {
        for (i, s) in M::STATES.iter().enumerate() {
            assert_eq!(M::index(*s), i, "{s:?} out of order");
        }
        for (i, e) in M::EVENTS.iter().enumerate() {
            assert_eq!(M::event_index(*e), i, "{e:?} out of order");
        }
        assert_eq!(M::NEXT.len(), M::STATES.len());
        let design_next = |s: M::State| -> u32 {
            design
                .iter()
                .filter(|(f, _)| *f == s)
                .flat_map(|(_, to)| to.iter())
                .fold(0, |acc, t| acc | M::bit(*t))
        };
        let mut reached = vec![0u32; M::STATES.len()];
        let mut runs = 0;
        for &s in M::STATES {
            assert_eq!(
                M::NEXT[M::index(s)],
                design_next(s),
                "NEXT of {s:?} differs from the design"
            );
            for &e in M::EVENTS {
                runs += 1;
                // Anything else is `Err(Refused)`.
                if let Ok(t) = M::transition(s, e) {
                    assert!(
                        design_next(s) & M::bit(t) != 0,
                        "{s:?} --{e:?}--> {t:?} is not in the design"
                    );
                    assert_eq!(M::bit(t) & !M::MASK, 0, "{t:?} not in this machine");
                    assert_ne!(M::MASK & M::bit(s), 0, "{s:?} not in this machine");
                    reached[M::index(s)] |= M::bit(t);
                }
            }
        }
        for &s in M::STATES {
            assert_eq!(
                reached[M::index(s)],
                design_next(s),
                "an edge from {s:?} has no event"
            );
        }
        runs
    }

    #[test]
    fn member_matches_the_design() {
        use Membership as S;
        let runs = exhaustive::<MemberFsm>(&[
            (S::Invited, &[S::Pending, S::Removed]),
            (S::Pending, &[S::Active, S::Removed]),
            (
                S::Active,
                &[S::Expiring, S::Expired, S::Suspended, S::Removed],
            ),
            (
                S::Expiring,
                &[S::Active, S::Expired, S::Suspended, S::Removed],
            ),
            (S::Expired, &[S::Active, S::Removed]),
            (S::Suspended, &[S::Active, S::Pending, S::Removed]),
            (
                S::Removed,
                &[S::Active, S::Expiring, S::Expired, S::Suspended],
            ),
        ]);
        assert_eq!(runs, 9 * 13);
    }

    #[test]
    fn controller_matches_the_design() {
        use Membership as S;
        let runs = exhaustive::<ControllerFsm>(&[
            (S::Invited, &[S::Pending, S::Removed]),
            (S::Pending, &[S::Active, S::Removed]),
            (
                S::Active,
                &[S::Suspended, S::Dormant, S::Objecting, S::Removed],
            ),
            (
                S::Suspended,
                &[
                    S::Active,
                    S::Suspended,
                    S::Objecting,
                    S::Pending,
                    S::Removed,
                ],
            ),
            (S::Objecting, &[S::Active, S::Removed]),
            (S::Dormant, &[S::Active, S::Pending, S::Removed]),
        ]);
        assert_eq!(runs, 9 * 11);
    }

    #[test]
    fn recovery_brings_back_or_removes_a_dormant_controller() {
        use ControllerEvent as E;
        use Membership as S;
        assert_eq!(
            ControllerFsm::transition(S::Dormant, E::RecoveryRestore),
            Ok(S::Active)
        );
        assert_eq!(
            ControllerFsm::transition(S::Dormant, E::RecoveryRemove),
            Ok(S::Removed)
        );
        assert_eq!(
            ControllerFsm::transition(S::Suspended, E::RecoveryRestore),
            Ok(S::Active)
        );
        assert_eq!(
            ControllerFsm::transition(S::Objecting, E::Remove),
            Err(super::super::Refused)
        );
    }

    #[test]
    fn frozen_members_and_equivocation_suspend_controllers() {
        use ControllerEvent as E;
        use Membership as S;
        for from in [S::Active, S::Suspended] {
            assert_eq!(
                ControllerFsm::transition(from, E::Suspend),
                Ok(S::Suspended)
            );
        }
        // A dormant controller is never suspended: a suspension ends
        // after 48 h, and only a reactivation with new keys may bring it
        // back. The caller treats this case as a no-op.
        for from in [S::Dormant, S::Objecting] {
            assert_eq!(
                ControllerFsm::transition(from, E::Suspend),
                Err(super::super::Refused)
            );
        }
        let dormant =
            crate::fsm::StateWord::new(crate::fsm::Role::Controller, S::Dormant, Liveness::Offline)
                .unwrap();
        let back = dormant
            .on_controller(E::Suspend)
            .and_then(|w| w.on_controller(E::Resume));
        assert!(back.is_err());
    }

    #[test]
    fn liveness_events_start_where_the_design_says() {
        use Liveness as S;
        use LivenessEvent as E;
        let refused = Err(super::super::Refused);
        assert_eq!(
            LivenessFsm::transition(S::Online, E::Timeout),
            Ok(S::Offline)
        );
        assert_eq!(LivenessFsm::transition(S::Sleeping, E::Timeout), refused);
        assert_eq!(
            LivenessFsm::transition(S::Sleeping, E::ExpectedOfflineEnded),
            Ok(S::Offline)
        );
        assert_eq!(
            LivenessFsm::transition(S::Online, E::ExpectedOfflineEnded),
            refused
        );
    }

    #[test]
    fn liveness_matches_the_design() {
        use Liveness as S;
        let runs = exhaustive::<LivenessFsm>(&[
            (S::Online, &[S::Offline, S::Sleeping]),
            (S::Offline, &[S::Online, S::Sleeping]),
            (S::Sleeping, &[S::Online, S::Offline]),
        ]);
        assert_eq!(runs, 3 * 4);
    }

    #[test]
    fn proposal_matches_the_design() {
        use ProposalState as S;
        let runs = exhaustive::<ProposalFsm>(&[
            (S::Draft, &[S::Signed]),
            (S::Signed, &[S::Collecting]),
            (
                S::Collecting,
                &[S::Ready, S::Rebased, S::Expired, S::Refused],
            ),
            (S::Rebased, &[S::Collecting, S::Refused]),
            (S::Ready, &[S::Applied, S::Refused]),
        ]);
        assert_eq!(runs, 8 * 8);
    }

    #[test]
    fn recovery_matches_the_design() {
        use RecoveryState as S;
        let runs = exhaustive::<RecoveryFsm>(&[
            (S::Started, &[S::Waiting]),
            (S::Waiting, &[S::Vetoed, S::Applied]),
        ]);
        assert_eq!(runs, 4 * 3);
    }

    #[test]
    fn write_transaction_matches_the_design() {
        use WriteState as S;
        let runs = exhaustive::<WriteFsm>(&[
            (S::Received, &[S::Verified, S::Refused]),
            (S::Verified, &[S::Prepared, S::Refused]),
            (S::Prepared, &[S::Committed, S::Conflict]),
            (S::Committed, &[S::Applied, S::Stuck]),
            (S::Stuck, &[S::Applied]),
            (S::Applied, &[S::Saved]),
            (S::Saved, &[S::Acked]),
        ]);
        assert_eq!(runs, 10 * 9);
    }
}
