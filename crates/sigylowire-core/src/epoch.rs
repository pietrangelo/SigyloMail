use crate::layout::{EPOCH_SECONDS, EPOCH_TOLERANCE_SECONDS, SENDER_LEAD_SECONDS};

/// Seconds since the Unix epoch, as told by the caller's clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnixTime(u64);

impl UnixTime {
    /// Wraps a number of seconds.
    #[must_use]
    pub const fn from_seconds(seconds: u64) -> Self {
        Self(seconds)
    }
}

/// A numbered interval of time, shared by the whole network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Epoch(u32);

impl Epoch {
    /// The epoch with this number.
    #[must_use]
    pub const fn new(number: u32) -> Self {
        Self(number)
    }

    /// The epoch's number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The epoch that contains `now`.
    #[must_use]
    pub fn containing(now: UnixTime) -> Self {
        // Saturates in the year 491,936.
        Self(u32::try_from(now.0 / EPOCH_SECONDS).unwrap_or(u32::MAX))
    }

    /// The epoch to write in a frame sent at `now`. It runs ahead of the clock,
    /// so that a frame sent near the end of an epoch does not arrive too late.
    #[must_use]
    pub fn for_sending(now: UnixTime) -> Self {
        Self::containing(UnixTime(now.0.saturating_add(SENDER_LEAD_SECONDS)))
    }

    /// First epoch acceptable at `now`: it ended less than a tolerance ago.
    fn oldest_at(now: UnixTime) -> Self {
        Self::containing(UnixTime(now.0.saturating_sub(EPOCH_TOLERANCE_SECONDS)))
    }

    /// Last epoch acceptable at `now`: it starts within a tolerance.
    fn newest_at(now: UnixTime) -> Self {
        Self::containing(UnixTime(now.0.saturating_add(EPOCH_TOLERANCE_SECONDS)))
    }
}

/// The epochs a node accepts right now, never more than two.
///
/// It only moves forward. If the clock is set back, the window stays where it
/// was: reopening an epoch whose replay tags are gone would reopen replays.
#[derive(Clone, Debug)]
pub struct EpochWindow {
    now: UnixTime,
    oldest: Epoch,
}

impl EpochWindow {
    /// A window for a node whose replay guard remembers every accepted frame,
    /// or that has never accepted one.
    #[must_use]
    pub fn starting_at(now: UnixTime) -> Self {
        Self { now, oldest: Epoch::oldest_at(now) }
    }

    /// A window for a node that restarted and lost its replay tags. It refuses
    /// every epoch already open at `now`, because the node could have accepted
    /// frames in it before.
    #[must_use]
    pub fn resuming_without_history(now: UnixTime) -> Self {
        Self { now, oldest: Epoch(Epoch::newest_at(now).0.saturating_add(1)) }
    }

    /// Moves the window to `now`, unless that would move it back.
    pub fn advance_to(&mut self, now: UnixTime) {
        self.now = self.now.max(now);
        self.oldest = self.oldest.max(Epoch::oldest_at(self.now));
    }

    /// Whether frames of `epoch` are admissible.
    #[must_use]
    pub fn accepts(&self, epoch: Epoch) -> bool {
        self.oldest <= epoch && epoch <= Epoch::newest_at(self.now)
    }

    /// The first epoch still admissible. Keys and tags before it can go.
    #[must_use]
    pub const fn oldest(&self) -> Epoch {
        self.oldest
    }
}
