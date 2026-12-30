//! A host's answer to a signed write (step S24, design "The ledger and
//! concurrent changes"): an ack (`sockowl/ack/v1`) or a conflict
//! (`sockowl/conflict/v1`), both signed with the host key.
//!
//! - [`AckV1`] says what became of the write, as a typed result
//!   ([`AckResultV1`]): applied, committed but not applied (the host is
//!   Stuck: the ledger entry is durable, the kernel table was not
//!   written), or refused with the reason. It carries the revision of the
//!   host after the write and the host's manifest head.
//! - [`ConflictV1`] answers a write whose `base_rev` is not the host's
//!   revision counter, an `AcceptBaseline` of a revision the host is no
//!   longer at, and a late answer to a question that another answer
//!   closed. It carries the current revision, the full rule set and the
//!   signed ledger events since `base_rev` (at most
//!   [`MAX_CONFLICT_ENTRIES`], the newest), so the controller can check
//!   them and decide again. For a late answer it names the first answer
//!   and the rule that it made ([`AnswerConflictV1`]).
//! - Both travel as [`SignedReplyV1`]: the signed map and its signature.
//!   The answer names the write by its signer and the BLAKE3 hash of the
//!   signed write map ([`write_ref`]), so the hub sends it to the sessions
//!   of the signer and a UI matches it to the write it sent.
//!
//! The hub checks the host's signature against its head before it
//! forwards an answer ([`verify_reply`]); a UI checks it again.

use std::fmt;

use serde::{Deserialize, Serialize};
use sockowl_proto::cbor::{self, Bytes, CborError};
use sockowl_proto::event::ActorId;
use sockowl_proto::ledger::{LedgerRuleV1, RevisionV1, RuleSetV2};
use sockowl_proto::local::{Answer, AskId, DestId, Origin};
use sockowl_proto::{Hash, RawStr, Versioned};

use crate::chain::ManifestState;
use crate::ledger::HostLedger;
use crate::manifest::MemberKind;
use crate::sign::{self, Context, KeyKind, PublicKey, SignError};
use crate::write::{MAX_WRITE_BYTES, SignedWriteV1};

/// Longest [`SignedReplyV1`] in bytes, checked before it is decoded.
pub const MAX_REPLY_BYTES: usize = 1024 * 1024;

/// Most ledger events in a conflict: the newest ones.
pub const MAX_CONFLICT_ENTRIES: usize = 64;

/// Longest reason of a refusal, in bytes.
pub const MAX_REASON: usize = 1024;

/// What became of a write.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AckResultV1 {
    /// Done: for a rule change, the ledger entry is written and the
    /// kernel table is in force.
    Applied,
    /// The ledger entry is durable, but the kernel table was not written
    /// (Stuck). The host writes it again from the ledger; until then the
    /// host refuses rule changes.
    CommittedNotApplied,
    /// Refused, nothing changed: the reason, as the host logged it.
    Refused(RawStr),
}

/// An ack of a write, `sockowl/ack/v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AckV1 {
    /// Always `sockowl/ack/v1`.
    pub ctx: Context,
    pub fleet: Hash,
    /// The host that answers.
    pub host: ActorId,
    /// The member that signed the write.
    pub by: ActorId,
    /// The BLAKE3 hash of the signed write map.
    pub write: Hash,
    /// The write carried a controller key signature. The hash covers the
    /// map only, so this tells the UI which envelope of it the host saw.
    pub controller: bool,
    pub result: AckResultV1,
    /// The host's revision after the write.
    pub rev: RevisionV1,
    /// The host's manifest head.
    pub head: Hash,
}

/// The answer that closed a question before this one came.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerConflictV1 {
    pub question: AskId,
    pub dest: DestId,
    /// Who answered: a local user or a controller.
    pub by: Origin,
    pub answer: Answer,
    /// The rule the answer made; None for an answer once.
    pub rule: Option<LedgerRuleV1>,
}

/// A conflict, `sockowl/conflict/v1`: nothing of the write was done.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictV1 {
    /// Always `sockowl/conflict/v1`.
    pub ctx: Context,
    pub fleet: Hash,
    pub host: ActorId,
    pub by: ActorId,
    pub write: Hash,
    /// The write carried a controller key signature. Without it the
    /// conflict is short: `rules` is empty, no `entries`, and `more` is
    /// set; the rule set hash is in `rev`.
    pub controller: bool,
    /// The `base_rev` of the write.
    pub base_rev: Option<u64>,
    /// The host's revision now.
    pub rev: RevisionV1,
    /// The host's full rule set now (its hash is in `rev`); empty in a
    /// short conflict.
    pub rules: RuleSetV2,
    /// The signed ledger events since `base_rev`, oldest first, as
    /// stored: at most [`MAX_CONFLICT_ENTRIES`], the newest; none in a
    /// short conflict.
    pub entries: Vec<Bytes>,
    /// Older events since `base_rev` were left out.
    pub more: bool,
    /// For a late answer to a question: the answer that closed it.
    pub answer: Option<AnswerConflictV1>,
    /// The host's manifest head.
    pub head: Hash,
}

/// An ack or a conflict as it travels: the signed map and the host key
/// signature over it. The bytes of `HostToHubV1::Ack` and of
/// `HubToUiV1::Ack` or `HubToUiV1::Conflict`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReplyV1 {
    pub reply: Bytes,
    pub sig: Bytes,
}

impl Versioned for SignedReplyV1 {
    const TYPE: &'static str = "sockowl/write/reply";
    const VERSION: u16 = 1;
}
sockowl_proto::versions!(SignedReplyV1);

/// A checked answer. One is made per answer and not kept: its size does
/// not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    Ack(AckV1),
    Conflict(ConflictV1),
}

impl Reply {
    /// The host that answers.
    pub fn host(&self) -> &ActorId {
        match self {
            Reply::Ack(a) => &a.host,
            Reply::Conflict(c) => &c.host,
        }
    }

    /// The signer of the write and the hash of its map.
    pub fn write(&self) -> (&ActorId, &Hash) {
        match self {
            Reply::Ack(a) => (&a.by, &a.write),
            Reply::Conflict(c) => (&c.by, &c.write),
        }
    }
}

/// Why an answer was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplyError {
    /// Over [`MAX_REPLY_BYTES`].
    TooLarge,
    Cbor(CborError),
    /// Not `sockowl/ack/v1` or `sockowl/conflict/v1`.
    WrongContext,
    /// The host is not a host member with a host key, or another host
    /// than the one expected.
    UnknownHost,
    Signature(SignError),
}

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReplyError::TooLarge => f.write_str("write answer too large"),
            ReplyError::Cbor(e) => write!(f, "write answer: {e}"),
            ReplyError::WrongContext => f.write_str("not an ack or a conflict"),
            ReplyError::UnknownHost => {
                f.write_str("the answer is not from the expected host of the fleet")
            }
            ReplyError::Signature(e) => write!(f, "write answer signature: {e}"),
        }
    }
}

impl std::error::Error for ReplyError {}

impl From<CborError> for ReplyError {
    fn from(e: CborError) -> Self {
        ReplyError::Cbor(e)
    }
}

impl From<SignError> for ReplyError {
    fn from(e: SignError) -> Self {
        match e {
            SignError::WrongContext => ReplyError::WrongContext,
            e => ReplyError::Signature(e),
        }
    }
}

/// The signer of a write and the BLAKE3 hash of its signed map; None if
/// the bytes are not a [`SignedWriteV1`]. Nothing is verified here: an
/// answer to an unverified write is a refusal.
pub fn write_ref(bytes: &[u8]) -> Option<(ActorId, Hash)> {
    if bytes.len() > MAX_WRITE_BYTES {
        return None;
    }
    let w: SignedWriteV1 = cbor::from_slice(bytes).ok()?;
    Some((w.by, Hash::of(&w.write.0)))
}

/// Whether the bytes are a [`SignedWriteV1`] with a controller key
/// signature (not verified here).
pub fn has_controller_sig(bytes: &[u8]) -> bool {
    bytes.len() <= MAX_WRITE_BYTES
        && cbor::from_slice::<SignedWriteV1>(bytes).is_ok_and(|w| w.controller_sig.is_some())
}

/// `why` cut to [`MAX_REASON`] bytes at a character boundary.
pub fn reason(why: &str) -> RawStr {
    let mut end = why.len().min(MAX_REASON);
    while !why.is_char_boundary(end) {
        end -= 1;
    }
    RawStr::from(&why[..end])
}

fn wrap((reply, sig): (Vec<u8>, [u8; 64])) -> Result<Vec<u8>, SignError> {
    Ok(cbor::to_vec(&SignedReplyV1 {
        reply: Bytes(reply),
        sig: Bytes(sig.to_vec()),
    })?)
}

/// Signs an ack with the host key of `ledger`. The bytes of a
/// [`SignedReplyV1`].
pub fn sign_ack(ledger: &HostLedger, ack: AckV1) -> Result<Vec<u8>, SignError> {
    wrap(ledger.sign_answer(ack)?)
}

/// Signs a conflict with the host key of `ledger`. When it is over
/// [`MAX_REPLY_BYTES`], the ledger events are left out (`more`); when it
/// is still over, an error.
pub fn sign_conflict(ledger: &HostLedger, mut c: ConflictV1) -> Result<Vec<u8>, SignError> {
    let out = wrap(ledger.sign_answer(&c)?)?;
    if out.len() <= MAX_REPLY_BYTES {
        return Ok(out);
    }
    c.more |= !c.entries.is_empty();
    c.entries.clear();
    let out = wrap(ledger.sign_answer(&c)?)?;
    if out.len() > MAX_REPLY_BYTES {
        return Err(SignError::Cbor(CborError::Encode(
            "the conflict answer is too large".into(),
        )));
    }
    Ok(out)
}

/// The host, the signer of the write and the hash of its signed map that
/// an answer names; None if the bytes are no answer. Nothing is verified
/// here: a UI matches an answer to its write with this before it checks
/// it with [`verify_reply`].
pub fn reply_ref(bytes: &[u8]) -> Option<(ActorId, ActorId, Hash)> {
    #[derive(Deserialize)]
    struct Ref {
        host: ActorId,
        by: ActorId,
        write: Hash,
    }
    if bytes.len() > MAX_REPLY_BYTES {
        return None;
    }
    let r: SignedReplyV1 = cbor::from_slice(bytes).ok()?;
    let r: Ref = cbor::from_slice(&r.reply.0).ok()?;
    Some((r.host, r.by, r.write))
}

/// Checks an answer against the manifest state `st`: decodes it, finds
/// the host it names (a host member with a host key; `from`, if given,
/// must be that host) and checks the host key signature. The checked
/// answer.
pub fn verify_reply(
    st: &ManifestState,
    from: Option<&ActorId>,
    bytes: &[u8],
) -> Result<Reply, ReplyError> {
    if bytes.len() > MAX_REPLY_BYTES {
        return Err(ReplyError::TooLarge);
    }
    let r: SignedReplyV1 = cbor::from_slice(bytes)?;
    let ctx = sign::context_of(&r.reply.0)?;
    #[derive(Deserialize)]
    struct Head {
        host: ActorId,
    }
    let head: Head = cbor::from_slice(&r.reply.0)?;
    if from.is_some_and(|f| *f != head.host) {
        return Err(ReplyError::UnknownHost);
    }
    let key = st
        .member(&head.host)
        .filter(|e| !e.is_removed() && e.member().kind == MemberKind::Host)
        .and_then(|e| e.member().host_key)
        .ok_or(ReplyError::UnknownHost)?;
    let key = PublicKey::from_bytes(KeyKind::Host, &key.0)?;
    let fleet = st.fleet();
    match ctx {
        Context::Ack => {
            let a = sign::verify::<AckV1>(&key, ctx, &fleet, r.reply.0, &r.sig.0)?;
            Ok(Reply::Ack(a.into_parts().1))
        }
        Context::Conflict => {
            let c = sign::verify::<ConflictV1>(&key, ctx, &fleet, r.reply.0, &r.sig.0)?;
            Ok(Reply::Conflict(c.into_parts().1))
        }
        _ => Err(ReplyError::WrongContext),
    }
}

#[cfg(test)]
mod tests;
