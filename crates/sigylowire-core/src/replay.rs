use std::{
    collections::{BTreeMap, HashSet},
    num::NonZeroUsize,
};

use thiserror::Error;

use crate::{epoch::Epoch, layout::REPLAY_TAG_LEN};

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

/// Port: remembers which frames were admitted.
///
/// Implementations fail closed: a tag they cannot remember is an error. They
/// never drop a tag of an open epoch to make room, and a durable one reports
/// success only once the tag would survive a restart.
pub trait ReplayGuard {
    /// Checks and records a tag in one step. `Ok` means it is new.
    ///
    /// # Errors
    ///
    /// See [`ReplayError`].
    fn register(&mut self, epoch: Epoch, tag: ReplayTag) -> Result<(), ReplayError>;

    /// Closes, for good, every epoch before `oldest`. [`NodeIngress`] calls it
    /// after the keys of those epochs are gone.
    ///
    /// [`NodeIngress`]: crate::NodeIngress
    fn forget_before(&mut self, oldest: Epoch);
}

/// A guard that keeps exact tags in memory.
///
/// An exact set, not a Bloom filter: false positives would silently lose good
/// mail, and an attacker who fills the filter would raise their number. Its tags
/// are lost on restart; see [`EpochWindow::resuming_without_history`].
///
/// [`EpochWindow::resuming_without_history`]: crate::EpochWindow::resuming_without_history
pub struct InMemoryReplayGuard {
    seen: BTreeMap<Epoch, HashSet<ReplayTag>>,
    capacity_per_epoch: NonZeroUsize,
    oldest: Epoch,
}

impl InMemoryReplayGuard {
    /// An empty guard that accepts at most this many frames per epoch.
    #[must_use]
    pub const fn new(capacity_per_epoch: NonZeroUsize) -> Self {
        Self { seen: BTreeMap::new(), capacity_per_epoch, oldest: Epoch::new(0) }
    }

    /// Number of tags held, over all open epochs.
    #[must_use]
    pub fn remembered(&self) -> usize {
        self.seen.values().map(HashSet::len).sum()
    }
}

impl ReplayGuard for InMemoryReplayGuard {
    fn register(&mut self, epoch: Epoch, tag: ReplayTag) -> Result<(), ReplayError> {
        if epoch < self.oldest {
            return Err(ReplayError::EpochClosed);
        }
        let tags = self.seen.entry(epoch).or_default();
        if tags.contains(&tag) {
            return Err(ReplayError::Replayed);
        }
        if tags.len() >= self.capacity_per_epoch.get() {
            return Err(ReplayError::Full);
        }
        tags.insert(tag);
        Ok(())
    }

    fn forget_before(&mut self, oldest: Epoch) {
        self.oldest = self.oldest.max(oldest);
        self.seen.retain(|epoch, _| *epoch >= self.oldest);
    }
}
