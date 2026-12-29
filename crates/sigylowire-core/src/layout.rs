//! Every size and duration of the protocol, in one place.
//!
//! **All values are provisional** until the v0.1 specification fixes them. The
//! routing field is sized for post-quantum hops: one ML-KEM-768 ciphertext is
//! 1,088 bytes, and five of them already take 5,440. After changing a size,
//! update `tests/vectors/generate.py` and run it.
//!
//! ```text
//! | version 1 | flags 1 | reserved 2 | epoch 4 | routing | body              |
//! |<------------- PREFIX_LEN ------------------>|         | block | overhead  |
//! ```

/// Size of every frame on the wire, whatever it carries.
pub const FRAME_LEN: usize = 16_384;
/// Version, flags, reserved bytes and epoch.
pub const PREFIX_LEN: usize = 8;
/// Layered routing header, including the MAC meant for each hop.
pub const ROUTING_LEN: usize = 6_144;
/// Encrypted body.
pub const BODY_LEN: usize = FRAME_LEN - PREFIX_LEN - ROUTING_LEN;
/// Part of the body spent on proving its integrity at the delivering hop.
pub const DELIVERY_OVERHEAD: usize = 16;
/// Padded plaintext recovered at the delivering hop.
pub const BLOCK_LEN: usize = BODY_LEN - DELIVERY_OVERHEAD;
/// Bytes of the length field at the start of a padded block.
pub(crate) const LENGTH_PREFIX_LEN: usize = 2;
/// Longest content that fits in one padded block.
pub const MAX_CONTENT_LEN: usize = BLOCK_LEN - LENGTH_PREFIX_LEN;
/// Size of a replay tag. Tags must behave as random values of this size.
pub const REPLAY_TAG_LEN: usize = 16;
/// Duration of an epoch.
pub const EPOCH_SECONDS: u64 = 3_600;
/// Epochs before the current one that are still accepted (late frames).
pub(crate) const PAST_EPOCHS: u32 = 1;
/// Epochs after the current one that are already accepted (clock skew).
pub(crate) const FUTURE_EPOCHS: u32 = 1;

// The length field is a u16, so every block offset must fit in one.
const _: () = assert!(BLOCK_LEN <= 0xffff);
