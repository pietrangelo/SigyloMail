use sigylowire_core::SlotDay;

use super::content::{Content, ContentKind};
use crate::core::{
    invitation::{expiry::Expiry, layout::DAYS_FROM_FIRST, values::Mode},
    session::codec::{Reader, Sink},
};

/// For how many days after the expiry day a contact can stay pending (SW-144).
const DAYS_AFTER_EXPIRY: u32 = 15;
/// From `D0`, the first day of a session, to its limit.
const MAX_DAYS_PENDING: u32 = DAYS_FROM_FIRST + DAYS_AFTER_EXPIRY;

/// Whether the user of a contact can write to it (SW-143).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// The safety code is not confirmed yet.
    Pending {
        /// The last day to do it.
        limit: Limit,
        /// Some mail has come, and waits.
        held: bool,
    },
    /// In person, or confirmed since then.
    Confirmed,
}

impl Status {
    /// That of the contact born from this invitation.
    pub fn born((mode, expiry): (Mode, Expiry)) -> Self {
        match mode {
            Mode::Remote => Self::Pending { limit: Limit::after(expiry), held: false },
            Mode::InPerson => Self::Confirmed,
        }
    }

    /// Once this message has come. `None` is a malformed one.
    pub fn after(self, message: Option<&Content>) -> Self {
        let mail = message.is_some_and(|content| content.kind() == ContentKind::Mail);
        match self {
            Self::Pending { limit, held } => Self::Pending { limit, held: held || mail },
            Self::Confirmed => Self::Confirmed,
        }
    }

    /// Adds the head of a saved contact. The two have different lengths, so one is never
    /// read as the other.
    pub fn write(self, sink: &mut dyn Sink) {
        sink.flag(self == Self::Confirmed);
        if let Self::Pending { limit, held } = self {
            sink.day(limit.0);
            sink.flag(held);
        }
    }

    /// Reads what [`write`](Self::write) wrote.
    pub fn read(reader: &mut Reader<'_>) -> Option<Self> {
        if reader.flag()? {
            return Some(Self::Confirmed);
        }
        let limit = Limit(SlotDay::new(reader.number()?));
        Some(Self::Pending { limit, held: reader.flag()? })
    }

    /// Whether a contact whose session is at this day can have it.
    pub fn is_possible(self, today: SlotDay) -> bool {
        match self {
            Self::Pending { limit, .. } => limit.is_possible(today),
            Self::Confirmed => true,
        }
    }
}

/// The last day on which a pending contact can be confirmed: the same on both sides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit(SlotDay);

impl Limit {
    /// That of the contact born from an invitation with this expiry day.
    pub fn after(expiry: Expiry) -> Self {
        Self(SlotDay::new(expiry.day().get().saturating_add(DAYS_AFTER_EXPIRY)))
    }

    /// Whether that day has ended.
    pub fn has_passed(self, today: SlotDay) -> bool {
        today > self.0
    }

    fn is_possible(self, today: SlotDay) -> bool {
        let left = self.0.get().checked_sub(today.get());
        left.is_some_and(|days| days <= MAX_DAYS_PENDING)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// SW-144.
    #[test]
    fn the_limit_ends_with_the_fifteenth_day_after_the_expiry_day() {
        for (expiry, last) in [(30, 45), (129, 144), (u32::MAX - 15, u32::MAX)] {
            let limit = Limit::after(Expiry::new(SlotDay::new(expiry)).unwrap());
            for (today, passed) in [(0, false), (expiry, false), (last, false)] {
                assert_eq!(limit.has_passed(SlotDay::new(today)), passed, "{today}");
            }
            let next = last.checked_add(1).map(SlotDay::new);
            assert!(next.is_none_or(|next| limit.has_passed(next)));
        }
    }

    /// Too late to matter, but it must not wrap and close at once.
    #[test]
    fn a_limit_at_the_end_of_the_calendar_does_not_overflow() {
        let limit = Limit::after(Expiry::new(SlotDay::new(u32::MAX)).unwrap());
        assert!(!limit.has_passed(SlotDay::new(u32::MAX)));
    }
}
