use super::layout::{
    EPOCH_SECONDS, EPOCH_TOLERANCE_SECONDS, REPLY_KEYS_SECONDS, SENDER_LEAD_SECONDS,
};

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

    /// The first instant at which a client must no longer hold the keys of a reply
    /// of this epoch: [`REPLY_KEYS_SECONDS`](crate::REPLY_KEYS_SECONDS) after the
    /// nodes stopped accepting its frames (SW-038).
    #[must_use]
    pub const fn reply_keys_expire_at(self) -> UnixTime {
        let end = (self.0 as u64).saturating_add(1).saturating_mul(EPOCH_SECONDS);
        UnixTime(end.saturating_add(EPOCH_TOLERANCE_SECONDS).saturating_add(REPLY_KEYS_SECONDS))
    }

    const fn after(self, epochs: u32) -> Self {
        Self(self.0.saturating_add(epochs))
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

    /// A window for a node that restarted, lost its replay tags and kept its
    /// keys. `last_opened` is what its [`EpochLog`](crate::EpochLog) holds: without it, the node
    /// must generate new keys and use [`starting_at`](Self::starting_at).
    ///
    /// It refuses that epoch, those open according to `now`, and all before. The
    /// clock alone is not enough: slightly slow after the restart, it would make
    /// an epoch already used look as if it had never opened.
    #[must_use]
    pub fn resuming_after(last_opened: Epoch, now: UnixTime) -> Self {
        Self { now, oldest: last_opened.max(Epoch::newest_at(now)).after(1) }
    }

    /// Moves the window to `now`, unless that would move it back.
    pub fn advance_to(&mut self, now: UnixTime) {
        self.now = self.now.max(now);
        self.oldest = self.oldest.max(Epoch::oldest_at(self.now));
    }

    /// Whether frames of `epoch` are admissible.
    #[must_use]
    pub fn accepts(&self, epoch: Epoch) -> bool {
        self.oldest <= epoch && epoch <= self.newest()
    }

    /// The last epoch opened so far.
    #[must_use]
    pub fn newest(&self) -> Epoch {
        Epoch::newest_at(self.now)
    }

    /// The first epoch still admissible. Keys and tags before it can go.
    #[must_use]
    pub const fn oldest(&self) -> Epoch {
        self.oldest
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    const E: Epoch = Epoch::new(10);

    /// Second `offset` of epoch 10. Epochs last 3,600 seconds.
    fn time(offset: i64) -> UnixTime {
        UnixTime::from_seconds(36_000_u64.checked_add_signed(offset).unwrap())
    }

    fn accepted_by(window: &EpochWindow) -> Vec<u32> {
        (0..20).filter(|e| window.accepts(Epoch::new(*e))).collect()
    }

    #[test]
    fn time_maps_to_epochs_at_the_boundary() {
        assert_eq!(Epoch::containing(time(-1)), Epoch::new(9));
        assert_eq!(Epoch::containing(time(0)), E);
        assert_eq!(Epoch::containing(UnixTime::from_seconds(u64::MAX)), Epoch::new(u32::MAX));
    }

    #[test]
    fn senders_move_to_the_next_epoch_ten_minutes_early() {
        assert_eq!(Epoch::for_sending(time(-601)), Epoch::new(9));
        assert_eq!(Epoch::for_sending(time(-600)), E);
    }

    /// SW-020.
    #[test]
    fn an_epoch_is_accepted_from_15_minutes_before_to_15_minutes_after() {
        let at = |offset| accepted_by(&EpochWindow::starting_at(time(offset)));
        assert_eq!(at(-901), [9]);
        assert_eq!(at(-900), [9, 10]);
        assert_eq!(at(899), [9, 10]);
        assert_eq!(at(900), [10]);
    }

    /// SW-021. Every second of two epochs, client and node each up to 120 s off, and
    /// a round trip of up to 1,200 s.
    #[test]
    fn a_frame_sent_by_the_rule_is_accepted_for_the_whole_round_trip() {
        for sent in 0..7_200 {
            for client_error in [-120, 0, 120] {
                let epoch = Epoch::for_sending(time(sent + client_error));
                for (trip, node_error) in [(0, -120), (0, 120), (1_200, -120), (1_200, 120)] {
                    let node = EpochWindow::starting_at(time(sent + trip + node_error));
                    assert!(
                        node.accepts(epoch),
                        "sent {sent}, {client_error}, {trip}, {node_error}"
                    );
                }
            }
        }
    }

    /// SW-038: `end(E) + 900 + 10,800`, whatever the clock says.
    #[test]
    fn reply_keys_expire_three_hours_after_the_window() {
        assert_eq!(E.reply_keys_expire_at(), time(3_600 + 900 + 10_800));
        assert_eq!(Epoch::new(0).reply_keys_expire_at(), UnixTime::from_seconds(15_300));
        let last = u64::from(u32::MAX) * 3_600 + 15_300;
        assert_eq!(Epoch::new(u32::MAX).reply_keys_expire_at(), UnixTime::from_seconds(last));
    }

    #[test]
    fn the_window_saturates_at_both_ends_of_time() {
        assert_eq!(accepted_by(&EpochWindow::starting_at(UnixTime::from_seconds(0))), [0]);
        let last = EpochWindow::starting_at(UnixTime::from_seconds(u64::MAX));
        assert!(last.accepts(Epoch::new(u32::MAX)));
        assert!(!last.accepts(Epoch::new(0)));
    }

    mod adversary {
        use super::*;

        #[test]
        fn a_clock_moved_back_does_not_reopen_old_epochs() {
            let mut window = EpochWindow::starting_at(time(0));
            window.advance_to(time(7_200));
            window.advance_to(time(-7_200));
            assert_eq!(accepted_by(&window), [11, 12]);
            assert_eq!(window.oldest(), Epoch::new(11));
        }

        /// SW-042 (trap D03). Neither the stored epoch nor those open by the clock.
        #[test]
        fn restarting_refuses_the_stored_epoch_and_every_open_one() {
            let first_accepted = |stored, offset| {
                let mut window = EpochWindow::resuming_after(Epoch::new(stored), time(offset));
                assert!(accepted_by(&window).is_empty());
                window.advance_to(time(2_699));
                assert!(!window.accepts(E));
                window.oldest()
            };
            assert_eq!(first_accepted(10, 0), Epoch::new(11));
            assert_eq!(first_accepted(3, 0), Epoch::new(11));
            assert_eq!(first_accepted(10, -36_000), Epoch::new(11));
        }
    }
}
