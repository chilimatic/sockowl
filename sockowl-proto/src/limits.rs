//! Limits every decoder checks before and while it parses.
//!
//! A message that breaks a limit is an error value, never a panic. On the
//! network it closes the connection and creates a red problem for that
//! host.

/// Largest Noise transport message, including the 16-byte tag.
pub const MAX_NOISE_MESSAGE: usize = 65_535;

/// Largest plaintext frame inside one Noise message, padding included.
/// Frames are padded to 1, 4, 16 or 32 KiB; a larger update is split into
/// several frames.
pub const MAX_FRAME: usize = 32 * 1024;

/// Bytes of the frame header at the start of each frame: version, kind,
/// flags, a reserved byte, the sequence number (`u64`) and the body length
/// (`u32`), both big endian. The header sits inside the padded frame, so
/// the length field is encrypted (`sockowl-transport`, `frame.rs`).
pub const FRAME_HEADER: usize = 16;

/// Largest payload in one frame: the frame without its header.
pub const MAX_FRAME_PAYLOAD: usize = MAX_FRAME - FRAME_HEADER;

/// Largest update made of several frames.
pub const MAX_UPDATE: usize = 4 * 1024 * 1024;

/// Longest line a local client may send to `sockowld`.
pub const MAX_LOCAL_LINE: usize = 64 * 1024;

/// Longest line a local client reads from `sockowld`.
///
/// This is a fixed memory guard, not a value derived from the worst case:
/// a worst-case snapshot has no useful bound (several lists of up to
/// [`MAX_LIST`] rows, with strings of up to [`MAX_LOCAL_LINE`] bytes). The
/// daemon does not bound its snapshot. A client that enforces it stops
/// with an error on a longer line and does not reconnect by itself,
/// because the daemon would send the same snapshot again. Not enforced
/// yet: `sockowl-desktop` enforces it from step U1a; the terminal UI
/// (`sockowl/src/remote.rs`) still reads without a limit.
pub const MAX_REPLY_LINE: usize = 64 * 1024 * 1024;

/// Longest string in any message, in bytes.
pub const MAX_STRING: usize = 4096;

/// Most items in any list or map in a message.
pub const MAX_LIST: usize = 65_536;

/// Most missing events a stream reader asks for at once. A larger gap is
/// asked for in parts of this size.
pub const MAX_GAP: usize = 4096;

/// Deepest nesting of lists, maps and structs in a message.
pub const MAX_DEPTH: usize = 32;

const _: () = assert!(MAX_FRAME + 16 <= MAX_NOISE_MESSAGE);
const _: () = assert!(MAX_STRING <= MAX_FRAME_PAYLOAD);
const _: () = assert!(MAX_FRAME <= MAX_UPDATE);
const _: () = assert!(MAX_REPLY_LINE > MAX_LOCAL_LINE);
