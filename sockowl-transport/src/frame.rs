//! Frames inside the Noise transport messages, format version 1, and the
//! length prefix of every message on the TCP stream.
//!
//! # On the TCP stream
//!
//! Every message (handshake message 1 and 2, and every transport message)
//! has a 2-byte big-endian length before it ([`LEN_PREFIX`]); a Noise
//! message is at most 65535 bytes, so the length always fits. A length of
//! zero or out of the bounds of the expected message is refused as soon
//! as the two bytes are read ([`StreamReader`]), so a peer cannot make the
//! reader wait for or keep more bytes than the next message may have.
//!
//! # Frame format v1
//!
//! The plaintext of one Noise transport message is one frame, padded with
//! zeros to a size class ([`crate::pad`]):
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 1 | format version, [`FORMAT_VERSION`] (1) |
//! | 1 | 1 | kind: [`Kind::Heartbeat`] (1) or [`Kind::Data`] (2) |
//! | 2 | 1 | flags: bit 0 [`FLAG_MORE`] (more frames of this update follow); other bits zero |
//! | 3 | 1 | reserved, zero |
//! | 4 | 8 | sequence number, big endian; 0 for the first frame of a session, then plus 1 |
//! | 12 | 4 | body length `n`, big endian |
//! | 16 | `n` | body |
//! | 16 + `n` | rest | padding, all zero |
//!
//! The length field is inside the encrypted part. A heartbeat has no body
//! and no flags. A data frame has a body of at least one byte. An update
//! larger than one frame is split into data frames with [`FLAG_MORE`] on
//! all but the last; a heartbeat between them is refused. The joined
//! update is at most [`MAX_UPDATE`] bytes. The body is opaque here; step
//! S14 puts the CBOR envelopes into it.
//!
//! The Noise nonce already refuses a replayed, dropped or reordered
//! message. The sequence number makes the order explicit in the frame and
//! is checked again, so a gap is an error value of this layer too.

use std::fmt;
use std::time::Instant;

use sockowl_proto::Versioned;
use sockowl_proto::limits::{FRAME_HEADER, MAX_FRAME, MAX_NOISE_MESSAGE, MAX_UPDATE};

use crate::handshake::{HANDSHAKE_TIMEOUT, HandshakeError, MSG1_LEN, MSG2_LEN};
use crate::pad::{self, SizeClasses};

/// The format version in byte 0 of every frame.
pub const FORMAT_VERSION: u8 = 1;

/// Flag: more data frames of the same update follow.
pub const FLAG_MORE: u8 = 0x01;

/// Bytes of the length prefix of a message on the TCP stream.
pub const LEN_PREFIX: usize = 2;

/// Bytes of the Noise authentication tag of a transport message.
pub const TAG_LEN: usize = 16;

/// Shortest transport message on the stream: a frame header and the tag.
pub const MIN_TRANSPORT: usize = FRAME_HEADER + TAG_LEN;

/// Longest transport message on the stream: the largest frame and the tag.
pub const MAX_TRANSPORT: usize = MAX_FRAME + TAG_LEN;

/// Longest time from the TCP accept to a full message 1. A sender that is
/// slower holds no connection longer than this.
pub const ACCEPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

const _: () = assert!(MAX_TRANSPORT <= MAX_NOISE_MESSAGE);
const _: () = assert!(MAX_NOISE_MESSAGE <= u16::MAX as usize);
const _: () = assert!(MAX_UPDATE <= u32::MAX as usize);

/// A frame in format version 1, as a versioned wire type.
pub struct FrameV1;

impl Versioned for FrameV1 {
    const TYPE: &'static str = "sockowl/transport/frame";
    const VERSION: u16 = FORMAT_VERSION as u16;
}

/// Why a frame, a stream message or a channel step failed. No variant
/// carries attacker bytes. Every error closes the channel.
#[derive(Debug)]
pub enum FrameError {
    /// Wrong version, kind, flags or reserved byte, or a body that does
    /// not fit the kind.
    Malformed,
    /// A length is over its limit: a stream message, a frame body or a
    /// joined update.
    TooLarge,
    /// A padding byte is not zero.
    BadPadding,
    /// The sequence number is not the expected one.
    Sequence,
    /// The peer sent more bytes than the limit per second of a session.
    RateExceeded,
    /// No full message from the peer for longer than the keepalive time.
    KeepaliveTimeout,
    /// A message on the stream did not arrive in time (from the TCP accept
    /// to a full message 1, or to message 2).
    Timeout,
    /// A split update was not complete within the update timeout.
    UpdateTimeout,
    /// The session is over its lifetime or its message count. A new
    /// handshake is needed.
    Expired,
    /// The send queue is full.
    QueueFull,
    /// The settings break a rule.
    Settings,
    /// The channel had an error before and is closed.
    Closed,
    /// An error of the Noise session (for example a message that did not
    /// decrypt).
    Handshake(HandshakeError),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::Malformed => f.write_str("malformed frame"),
            FrameError::TooLarge => f.write_str("message over the size limit"),
            FrameError::BadPadding => f.write_str("padding is not zero"),
            FrameError::Sequence => f.write_str("wrong frame sequence number"),
            FrameError::RateExceeded => f.write_str("peer sent too many bytes per second"),
            FrameError::KeepaliveTimeout => f.write_str("no message from the peer in time"),
            FrameError::Timeout => f.write_str("message did not arrive in time"),
            FrameError::UpdateTimeout => f.write_str("split update not complete in time"),
            FrameError::Expired => f.write_str("session lifetime over"),
            FrameError::QueueFull => f.write_str("send queue full"),
            FrameError::Settings => f.write_str("invalid transport settings"),
            FrameError::Closed => f.write_str("channel closed after an error"),
            FrameError::Handshake(e) => write!(f, "session: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<HandshakeError> for FrameError {
    fn from(e: HandshakeError) -> FrameError {
        FrameError::Handshake(e)
    }
}

/// The kind of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Padding only, sent at a tick with nothing to send.
    Heartbeat = 1,
    /// A part of an update.
    Data = 2,
}

/// A decoded frame. The body borrows from the plaintext.
#[derive(Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub kind: Kind,
    pub more: bool,
    pub seq: u64,
    pub body: &'a [u8],
}

/// Writes one frame, padded with zeros to the smallest class of `classes`
/// that holds it. Error [`FrameError::TooLarge`] if the header and the
/// body are larger than the largest class; [`FrameError::Malformed`] for
/// a body that does not fit the kind.
pub fn encode(
    kind: Kind,
    more: bool,
    seq: u64,
    body: &[u8],
    classes: &SizeClasses,
) -> Result<Vec<u8>, FrameError> {
    let ok = match kind {
        Kind::Heartbeat => body.is_empty() && !more,
        Kind::Data => !body.is_empty(),
    };
    if !ok {
        return Err(FrameError::Malformed);
    }
    let len = FRAME_HEADER
        .checked_add(body.len())
        .ok_or(FrameError::TooLarge)?;
    let class = classes.class_for(len).ok_or(FrameError::TooLarge)?;
    let body_len = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge)?;
    let mut out = vec![0u8; class];
    out[0] = FORMAT_VERSION;
    out[1] = kind as u8;
    out[2] = if more { FLAG_MORE } else { 0 };
    out[4..12].copy_from_slice(&seq.to_be_bytes());
    out[12..16].copy_from_slice(&body_len.to_be_bytes());
    out[FRAME_HEADER..len].copy_from_slice(body);
    Ok(out)
}

/// Reads one frame from a decrypted plaintext. Every rule of the format is
/// checked; a bad frame is an error value, never a panic.
pub fn decode(plain: &[u8]) -> Result<Frame<'_>, FrameError> {
    if plain.len() > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    let (header, rest) = plain
        .split_first_chunk::<FRAME_HEADER>()
        .ok_or(FrameError::Malformed)?;
    if header[0] != FORMAT_VERSION || header[3] != 0 || header[2] & !FLAG_MORE != 0 {
        return Err(FrameError::Malformed);
    }
    let more = header[2] & FLAG_MORE != 0;
    let kind = match header[1] {
        1 => Kind::Heartbeat,
        2 => Kind::Data,
        _ => return Err(FrameError::Malformed),
    };
    let mut seq = [0u8; 8];
    seq.copy_from_slice(&header[4..12]);
    let mut n = [0u8; 4];
    n.copy_from_slice(&header[12..16]);
    let n = usize::try_from(u32::from_be_bytes(n)).map_err(|_| FrameError::TooLarge)?;
    if n > rest.len() {
        return Err(FrameError::TooLarge);
    }
    let (body, padding) = rest.split_at(n);
    if !pad::is_zero(padding) {
        return Err(FrameError::BadPadding);
    }
    let ok = match kind {
        Kind::Heartbeat => body.is_empty() && !more,
        Kind::Data => !body.is_empty(),
    };
    if !ok {
        return Err(FrameError::Malformed);
    }
    Ok(Frame {
        kind,
        more,
        seq: u64::from_be_bytes(seq),
        body,
    })
}

/// `msg` with its 2-byte length prefix for the TCP stream. Error
/// [`FrameError::TooLarge`] for an empty message or one longer than a
/// Noise message.
pub fn prefixed(msg: &[u8]) -> Result<Vec<u8>, FrameError> {
    if msg.is_empty() || msg.len() > MAX_NOISE_MESSAGE {
        return Err(FrameError::TooLarge);
    }
    let len = u16::try_from(msg.len()).map_err(|_| FrameError::TooLarge)?;
    let mut out = Vec::with_capacity(LEN_PREFIX + msg.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(msg);
    Ok(out)
}

/// Reads length-prefixed messages from the bytes of a TCP stream, one at a
/// time, with bounds per message and an optional deadline.
///
/// [`StreamReader::feed`] takes bytes up to the end of the current message
/// and no further, so the buffer never holds more than the upper bound of
/// one message. The caller sets the bounds of the next message (for
/// example from handshake to transport) between two messages.
#[derive(Debug)]
pub struct StreamReader {
    prefix: [u8; LEN_PREFIX],
    have_prefix: usize,
    need: usize,
    buf: Vec<u8>,
    min: usize,
    max: usize,
    deadline: Option<Instant>,
    closed: bool,
}

impl StreamReader {
    /// A reader for messages of `min` to `max` bytes (both at least 1, at
    /// most [`MAX_NOISE_MESSAGE`]).
    pub fn new(min: usize, max: usize, deadline: Option<Instant>) -> StreamReader {
        let max = max.min(MAX_NOISE_MESSAGE);
        StreamReader {
            prefix: [0; LEN_PREFIX],
            have_prefix: 0,
            need: 0,
            buf: Vec::new(),
            min: min.clamp(1, max.max(1)),
            max,
            deadline,
            closed: false,
        }
    }

    /// The responder after the TCP accept at `accepted`: exactly one
    /// message 1 within [`ACCEPT_TIMEOUT`].
    pub fn initiation(accepted: Instant) -> StreamReader {
        StreamReader::new(MSG1_LEN, MSG1_LEN, accepted.checked_add(ACCEPT_TIMEOUT))
    }

    /// The initiator after it sent message 1 at `sent`: exactly one
    /// message 2 within [`HANDSHAKE_TIMEOUT`].
    pub fn response(sent: Instant) -> StreamReader {
        StreamReader::new(MSG2_LEN, MSG2_LEN, sent.checked_add(HANDSHAKE_TIMEOUT))
    }

    /// Transport messages, without a deadline (the channel has the
    /// keepalive time). Make it after the last handshake message: the
    /// handshake readers stop at the end of their message, so no byte of
    /// the first transport message is lost.
    pub fn transport() -> StreamReader {
        StreamReader::new(MIN_TRANSPORT, MAX_TRANSPORT, None)
    }

    /// True if part of a message was read.
    pub fn is_partial(&self) -> bool {
        self.have_prefix > 0
    }

    /// Error [`FrameError::Timeout`] if the deadline passed. Call it on a
    /// timer, also when no bytes arrive.
    pub fn check(&self, now: Instant) -> Result<(), FrameError> {
        match self.deadline {
            Some(d) if now > d => Err(FrameError::Timeout),
            _ => Ok(()),
        }
    }

    /// Takes bytes from `data` up to the end of the current message.
    /// Returns how many bytes it took and the message, if it is complete.
    /// The caller passes the rest of `data` again.
    /// After any error the reader is closed and every later call gives
    /// [`FrameError::Closed`].
    pub fn feed(
        &mut self,
        data: &[u8],
        now: Instant,
    ) -> Result<(usize, Option<Vec<u8>>), FrameError> {
        if self.closed {
            return Err(FrameError::Closed);
        }
        let r = self.feed_inner(data, now);
        if r.is_err() {
            self.closed = true;
            self.buf = Vec::new();
        }
        r
    }

    fn feed_inner(
        &mut self,
        data: &[u8],
        now: Instant,
    ) -> Result<(usize, Option<Vec<u8>>), FrameError> {
        self.check(now)?;
        let mut used = 0;
        while self.have_prefix < LEN_PREFIX {
            let Some(&b) = data.get(used) else {
                return Ok((used, None));
            };
            self.prefix[self.have_prefix] = b;
            self.have_prefix += 1;
            used += 1;
            if self.have_prefix == LEN_PREFIX {
                let n = usize::from(u16::from_be_bytes(self.prefix));
                if n > self.max {
                    return Err(FrameError::TooLarge);
                }
                if n < self.min {
                    return Err(FrameError::Malformed);
                }
                self.need = n;
                self.buf = Vec::with_capacity(n);
            }
        }
        let rest = data.get(used..).unwrap_or(&[]);
        let take = rest.len().min(self.need - self.buf.len());
        self.buf.extend_from_slice(&rest[..take]);
        used += take;
        if self.buf.len() < self.need {
            return Ok((used, None));
        }
        self.have_prefix = 0;
        self.need = 0;
        Ok((used, Some(std::mem::take(&mut self.buf))))
    }
}

#[cfg(test)]
pub(crate) mod tests;
