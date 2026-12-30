use sigylowire_core::SlotDay;

use super::layout::{DAYS_FROM_FIRST, MAX_DAYS_FROM_ISSUE};

/// The expiry day of an invitation, never below 30: `D0` always exists (SW-130).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expiry(SlotDay);

impl Expiry {
    /// This day, if an invitation can expire on it.
    pub fn new(day: SlotDay) -> Option<Self> {
        (day.get() >= DAYS_FROM_FIRST).then_some(Self(day))
    }

    /// The day itself.
    pub fn day(self) -> SlotDay {
        self.0
    }

    /// `D0`.
    pub fn first_day(self) -> SlotDay {
        SlotDay::new(self.0.get().saturating_sub(DAYS_FROM_FIRST))
    }

    /// Whether an invitation issued `today` may have it.
    pub fn may_be_issued(self, today: SlotDay) -> bool {
        let left = self.0.get().checked_sub(today.get());
        left.is_some_and(|days| days <= MAX_DAYS_FROM_ISSUE)
    }

    /// Whether the replier may use the invitation `today`: from `D0` to the expiry
    /// day, both included.
    pub fn admits(self, today: SlotDay) -> bool {
        (self.first_day()..=self.0).contains(&today)
    }

    /// Whether the day after the expiry day has ended (SW-132).
    pub fn is_over(self, today: SlotDay) -> bool {
        today.get().checked_sub(self.0.get()).is_some_and(|past| past > 1)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn day(number: u32) -> SlotDay {
        SlotDay::new(number)
    }

    fn expiry(number: u32) -> Expiry {
        Expiry::new(day(number)).unwrap()
    }

    /// SW-130.
    #[test]
    fn an_expiry_day_below_30_does_not_exist() {
        for number in [0, 1, 29] {
            assert_eq!(Expiry::new(day(number)), None, "{number}");
        }
        for number in [30, 31, u32::MAX] {
            assert_eq!(expiry(number).day(), day(number));
        }
    }

    /// RFC 0001, §7.2: `D0 = expiry day - 30`.
    #[test]
    fn the_first_day_is_30_days_before_the_expiry_day() {
        for (number, first) in [(30, 0), (31, 1), (129, 99), (u32::MAX, u32::MAX - 30)] {
            assert_eq!(expiry(number).first_day(), day(first));
        }
    }

    /// SW-130.
    #[test]
    fn an_invitation_expires_at_most_29_days_after_its_issue() {
        for (today, allowed) in [(99, false), (100, true), (129, true), (130, false)] {
            assert_eq!(expiry(129).may_be_issued(day(today)), allowed, "{today}");
        }
    }

    /// SW-130.
    #[test]
    fn the_replier_has_from_the_first_day_to_the_expiry_day_both_included() {
        for (today, admitted) in [(98, false), (99, true), (129, true), (130, false)] {
            assert_eq!(expiry(129).admits(day(today)), admitted, "{today}");
        }
    }

    /// SW-132.
    #[test]
    fn an_invitation_is_over_when_the_day_after_the_expiry_day_ends() {
        for (today, over) in [(0, false), (129, false), (130, false), (131, true)] {
            assert_eq!(expiry(129).is_over(day(today)), over, "{today}");
        }
    }

    mod adversary {
        use super::*;

        /// Every sum and difference at the two ends of what a number can hold.
        #[test]
        fn the_ends_of_time_do_not_overflow() {
            let last = expiry(u32::MAX);
            assert!(last.may_be_issued(day(u32::MAX)) && last.may_be_issued(day(u32::MAX - 29)));
            assert!(!last.may_be_issued(day(u32::MAX - 30)) && !last.may_be_issued(day(0)));
            assert!(last.admits(day(u32::MAX)) && last.admits(day(u32::MAX - 30)));
            assert!(!last.admits(day(u32::MAX - 31)) && !last.admits(day(0)));
            assert!(!last.is_over(day(u32::MAX)));
            assert!(expiry(u32::MAX - 2).is_over(day(u32::MAX)));
            let first = expiry(30);
            assert!(first.admits(day(0)) && !first.admits(day(31)));
            assert!(first.may_be_issued(day(1)) && !first.may_be_issued(day(0)));
            assert!(first.is_over(day(u32::MAX)));
        }
    }
}
