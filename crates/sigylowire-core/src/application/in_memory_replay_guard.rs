use std::{
    collections::{BTreeMap, HashSet},
    num::NonZeroUsize,
};

use super::ports::ReplayGuard;
use crate::core::{Epoch, ReplayError, ReplayTag};

/// A guard that keeps exact tags in memory.
///
/// An exact set, not a Bloom filter: false positives would silently lose good
/// mail, and an attacker who fills the filter would raise their number. Its tags
/// are lost on restart; see [`EpochWindow::resuming_after`].
///
/// [`EpochWindow::resuming_after`]: crate::EpochWindow::resuming_after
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
