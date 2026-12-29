use crate::layout::{EPOCH_SECONDS, FUTURE_EPOCHS, PAST_EPOCHS};

/// A numbered interval of time, shared by the whole network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Epoch(u32);

impl Epoch {
    /// The epoch with this number.
    #[must_use]
    pub const fn new(number: u32) -> Self {
        Self(number)
    }

    /// The epoch that contains a Unix time, or `None` beyond the last epoch.
    #[must_use]
    pub fn from_unix_seconds(seconds: u64) -> Option<Self> {
        u32::try_from(seconds / EPOCH_SECONDS).ok().map(Self)
    }

    /// The epoch's number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    const fn before(self, epochs: u32) -> Self {
        Self(self.0.saturating_sub(epochs))
    }

    const fn after(self, epochs: u32) -> Self {
        Self(self.0.saturating_add(epochs))
    }
}

/// The epochs a node accepts right now.
///
/// It only moves forward. If the clock is set back, the window stays where it
/// was: reopening an epoch whose replay tags are gone would reopen replays.
#[derive(Clone, Debug)]
pub struct EpochWindow {
    current: Epoch,
    oldest: Epoch,
}

impl EpochWindow {
    /// A window for a node whose replay guard remembers every accepted frame,
    /// or that has never accepted one.
    #[must_use]
    pub const fn starting_at(now: Epoch) -> Self {
        Self { current: now, oldest: now.before(PAST_EPOCHS) }
    }

    /// A window for a node that restarted and lost its replay tags. It refuses
    /// every epoch the node could have accepted before, which means refusing
    /// everything until the clock moves on.
    #[must_use]
    pub const fn resuming_without_history(now: Epoch) -> Self {
        Self { current: now, oldest: now.after(FUTURE_EPOCHS).after(1) }
    }

    /// Moves the window to `now`, unless that would move it back.
    pub fn advance_to(&mut self, now: Epoch) {
        self.current = self.current.max(now);
        self.oldest = self.oldest.max(self.current.before(PAST_EPOCHS));
    }

    /// Whether frames of `epoch` are admissible.
    #[must_use]
    pub fn accepts(&self, epoch: Epoch) -> bool {
        self.oldest <= epoch && epoch <= self.current.after(FUTURE_EPOCHS)
    }

    /// The first epoch still admissible. Replay tags before it can go.
    #[must_use]
    pub const fn oldest(&self) -> Epoch {
        self.oldest
    }
}
