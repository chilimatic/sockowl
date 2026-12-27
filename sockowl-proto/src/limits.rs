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

/// Largest manifest data in one `DeliverManifest` request: the bytes of
/// one genesis file. A genesis of 1 024 members (the most it may have)
/// is far smaller.
pub const MAX_MANIFEST: usize = 1024 * 1024;

/// Longest line the relay (`sockowl-relay`, known by its peer uid) may
/// send to `sockowld`: a `DeliverManifest` with [`MAX_MANIFEST`] bytes in
/// base64, and room for the JSON around it. Every other client has
/// [`MAX_LOCAL_LINE`].
pub const MAX_RELAY_LINE: usize = MAX_MANIFEST / 3 * 4 + 64 * 1024;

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

/// Bytes of the big-endian length before each envelope in an update on
/// the network ([`crate::net`]).
pub const ENVELOPE_LEN_PREFIX: usize = 4;

/// Most entries in the string table of one direction of a session
/// ([`crate::delta`]). A sender that would go over starts a new table
/// with a full snapshot.
pub const MAX_STRINGS: usize = MAX_LIST;

/// Most bytes of all strings in the string table of one direction of a
/// session.
pub const MAX_STRING_BYTES: usize = 8 * 1024 * 1024;

/// Most nodes (values, keys, list and map items) of the snapshot tree a
/// delta decoder builds, copies of unchanged parts included. A first
/// value: about 10 000 flows. Measure on a busy host (step S19).
pub const MAX_TREE_NODES: usize = 2 * 1024 * 1024;

/// Most bytes of all strings in the snapshot tree a delta decoder builds,
/// copies included.
pub const MAX_TREE_BYTES: usize = 16 * 1024 * 1024;

/// Most message types in a hello ([`crate::hello`]).
pub const MAX_HELLO_TYPES: usize = 64;

/// Longest type name, for example `sockowl/net/host-to-hub`.
pub const MAX_TYPE_NAME: usize = 64;

const _: () = assert!(MAX_FRAME + 16 <= MAX_NOISE_MESSAGE);
const _: () = assert!(MAX_STRING <= MAX_FRAME_PAYLOAD);
const _: () = assert!(MAX_FRAME <= MAX_UPDATE);
const _: () = assert!(MAX_REPLY_LINE > MAX_LOCAL_LINE);
const _: () = assert!(MAX_RELAY_LINE > MAX_MANIFEST.div_ceil(3) * 4 + 1024);
const _: () = assert!(MAX_REPLY_LINE > MAX_RELAY_LINE + 1024);
const _: () = assert!(MAX_STRING_BYTES >= MAX_UPDATE);
const _: () = assert!(MAX_TREE_BYTES >= MAX_STRING_BYTES);
const _: () = assert!(MAX_TYPE_NAME <= MAX_STRING);
