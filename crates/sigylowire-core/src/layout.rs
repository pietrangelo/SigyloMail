//! Every size and duration of the protocol, in one place.
//!
//! Values come from RFC 0001 (SigyloWire v0.1), sections 5 and 6. After changing
//! one, update `tests/vectors/generate.py` and run it. Integers are big endian.
//!
//! ```text
//! 0        1     2      3      4      8     40      4808          16384
//! | version | kind | suite | flags | epoch | dest | header | payload |
//! |<------------ PREFIX_LEN ------------->|
//! ```

/// Size of every frame on the wire, whatever it carries.
pub const FRAME_LEN: usize = 16_384;
/// Version, kind, suite, flags and epoch: associated data of every layer.
pub const PREFIX_LEN: usize = 8;
/// Identifier of a node, and size of the destination field.
pub const NODE_ID_LEN: usize = 32;
/// Most hops a route can have.
pub const MAX_HOPS: usize = 4;
/// One header layer: X-Wing ciphertext (1,120), sealed routing (40), MAC (32).
pub const HEADER_LAYER_LEN: usize = 1_120 + 40 + 32;
/// Nested header. At hop `j` of `MAX_HOPS`, counted from 1, only the first
/// `MAX_HOPS + 1 - j` layers mean something. The rest is random filler that
/// nobody authenticates.
pub const HEADER_LEN: usize = MAX_HOPS * HEADER_LAYER_LEN;
/// Zeros that open every payload. Finding them proves its integrity, which only
/// the last hop can check.
pub const PAYLOAD_CHECK_LEN: usize = 16;
/// Encrypted payload.
pub const PAYLOAD_LEN: usize = PAYLOAD_CHECK_LEN + REQUEST_LEN;
/// Request to a mailbox: command (1), reserved (3), reply block, body.
pub const REQUEST_LEN: usize = 4 + SURB_LEN + REQUEST_BODY_LEN;
/// Single-use reply block: epoch (4), first hop, header, reply key (32).
pub const SURB_LEN: usize = 4 + NODE_ID_LEN + HEADER_LEN + 32;
/// Argument of a request, always this long.
pub const REQUEST_BODY_LEN: usize = 6_720;
/// Padded plaintext inside a blob, the content of a slot. Clients pad and unpad it; nodes never
/// see it.
pub const BLOB_PLAINTEXT_LEN: usize = 6_104;
/// Bytes of the length field at the start of a padded block.
pub(crate) const LENGTH_PREFIX_LEN: usize = 2;
/// Size of a replay tag.
pub const REPLAY_TAG_LEN: usize = 32;
/// Duration of an epoch.
pub const EPOCH_SECONDS: u64 = 3_600;
/// How far outside its epoch a frame is still accepted, on either side.
pub(crate) const EPOCH_TOLERANCE_SECONDS: u64 = 900;
/// How early senders move to the next epoch.
pub(crate) const SENDER_LEAD_SECONDS: u64 = 600;
/// Longest time a mix may be asked to hold a frame.
pub const MAX_HOP_DELAY_MS: u32 = 600_000;

const _: () = assert!(PREFIX_LEN + NODE_ID_LEN + HEADER_LEN + PAYLOAD_LEN == FRAME_LEN);
// Otherwise three epochs could be open at once.
const _: () = assert!(2 * EPOCH_TOLERANCE_SECONDS < EPOCH_SECONDS);
