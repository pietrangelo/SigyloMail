use thiserror::Error;

use super::layout::REPLAY_TAG_LEN;

/// Identifies one frame at one hop.
///
/// The [`FrameOpener`](crate::FrameOpener) derives it from the secret of that
/// hop. It never travels: a value visible in the frame would link its hops.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReplayTag([u8; REPLAY_TAG_LEN]);

impl ReplayTag {
    /// Wraps the output of a key derivation.
    #[must_use]
    pub const fn new(bytes: [u8; REPLAY_TAG_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw tag, for guards that store it elsewhere.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; REPLAY_TAG_LEN] {
        &self.0
    }
}

/// Why a tag was not registered. In every case the frame must be discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ReplayError {
    /// The tag was already there.
    #[error("frame already seen")]
    Replayed,
    /// The epoch holds as many tags as allowed.
    #[error("replay guard full for this epoch")]
    Full,
    /// The epoch's tags are gone, so freshness can no longer be proved.
    #[error("epoch closed")]
    EpochClosed,
    /// The storage behind the guard failed.
    #[error("replay storage unavailable")]
    Unavailable,
}
