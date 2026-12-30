/// The day from which slots are derived, and by which a session counts time.
///
/// It is that of the last valid epoch document, never the local clock (SW-024).
/// It is not an [`Epoch`](crate::Epoch), and one is not accepted for the other:
///
/// ```compile_fail,E0308
/// let day: sigylowire_core::SlotDay = sigylowire_core::Epoch::new(1);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotDay(u32);

impl SlotDay {
    /// The day with this number.
    #[must_use]
    pub const fn new(number: u32) -> Self {
        Self(number)
    }

    /// The day's number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_keep_their_number_and_their_order() {
        for number in [0, 1, 20_000, u32::MAX] {
            assert_eq!(SlotDay::new(number).get(), number);
        }
        assert!(SlotDay::new(99) < SlotDay::new(100));
        assert_eq!(SlotDay::new(100), SlotDay::new(100));
        assert_ne!(SlotDay::new(100), SlotDay::new(101));
    }
}
