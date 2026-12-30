use std::collections::BTreeMap;

use sigylowire_core::SlotDay;

use super::{layout::RETENTION_DAYS, values::Duplicate};

/// Values that are forgotten after 16 days (SW-127), or before if there are more
/// than `LIMIT`: then the lowest key goes first (SW-126).
pub struct Expiring<K, V, const LIMIT: usize>(BTreeMap<K, (V, SlotDay)>);

impl<K: Copy + Ord, V, const LIMIT: usize> Expiring<K, V, LIMIT> {
    /// Nothing to remember.
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Remembers a value from `today` on.
    pub fn insert(&mut self, key: K, value: V, today: SlotDay) {
        self.0.insert(key, (value, today));
        while self.0.len() > LIMIT {
            self.0.pop_first();
        }
    }

    /// The value with this key, if it is still remembered.
    pub fn get(&self, key: K) -> Option<&V> {
        self.0.get(&key).map(|(value, _)| value)
    }

    /// Takes a value out: whoever has it has the only one.
    pub fn take(&mut self, key: K) -> Option<V> {
        self.0.remove(&key).map(|(value, _)| value)
    }

    /// Forgets what is too old for `today`.
    pub fn expire(&mut self, today: SlotDay) {
        self.0.retain(|_, (_, since)| !is_expired(*since, today));
    }

    /// How many values there are, at most `LIMIT`.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Everything, from the lowest key.
    pub fn iter(&self) -> impl Iterator<Item = (K, &V, SlotDay)> {
        self.0.iter().map(|(key, (value, since))| (*key, value, *since))
    }

    /// Adds a saved value. It must come after all the others, so that the same
    /// content has one saved form, and must still have a reason to be there.
    pub fn restore(&mut self, key: K, value: V, since: SlotDay, today: SlotDay) -> Option<()> {
        let ordered = self.0.last_key_value().is_none_or(|(last, _)| *last < key);
        if !ordered || self.0.len() >= LIMIT || is_expired(since, today) {
            return None;
        }
        self.0.insert(key, (value, since));
        Some(())
    }
}

impl<K: Copy + Ord, V: Duplicate, const LIMIT: usize> Duplicate for Expiring<K, V, LIMIT> {
    fn duplicate(&self) -> Self {
        let copy = |(key, (value, since)): (&K, &(V, SlotDay))| (*key, (value.duplicate(), *since));
        Self(self.0.iter().map(copy).collect())
    }
}

/// SW-127: `today >= since + 16`, without the sum that could overflow.
fn is_expired(since: SlotDay, today: SlotDay) -> bool {
    today.get().saturating_sub(since.get()) >= RETENTION_DAYS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(number: u32) -> SlotDay {
        SlotDay::new(number)
    }

    #[test]
    fn beyond_the_limit_the_lowest_key_goes() {
        let mut values = Expiring::<u32, char, 2>::new();
        for (key, value) in [(5, 'a'), (3, 'b'), (4, 'c')] {
            values.insert(key, value, day(1));
        }
        assert_eq!(values.len(), 2);
        assert_eq!(values.get(3), None);
        assert_eq!(values.take(5), Some('a'));
        assert_eq!(values.get(5), None);
    }

    mod adversary {
        use super::*;

        /// The last days that a number can hold.
        #[test]
        fn the_end_of_time_neither_overflows_nor_keeps_forever() {
            let mut values = Expiring::<u32, char, 2>::new();
            values.insert(1, 'a', day(u32::MAX - 16));
            values.expire(day(u32::MAX - 1));
            assert_eq!(values.len(), 1);
            values.expire(day(u32::MAX));
            assert_eq!(values.len(), 0);
        }

        #[test]
        fn a_saved_list_out_of_order_too_long_or_expired_is_refused() {
            let mut values = Expiring::<u32, char, 2>::new();
            assert_eq!(values.restore(5, 'a', day(1), day(17)), None);
            assert_eq!(values.restore(5, 'a', day(2), day(17)), Some(()));
            assert_eq!(values.restore(5, 'b', day(2), day(17)), None);
            assert_eq!(values.restore(4, 'b', day(2), day(17)), None);
            assert_eq!(values.restore(6, 'b', day(2), day(17)), Some(()));
            assert_eq!(values.restore(7, 'c', day(2), day(17)), None);
        }
    }
}
