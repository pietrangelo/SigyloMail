//! Fixed-size fields: how they are put together, taken apart and saved.

use std::mem;

use sigylowire_core::SlotDay;
use zeroize::Zeroizing;

use super::record::Record;

/// The parts one after the other, then zeros. The caller chooses `N` to hold them.
pub fn join<const N: usize>(parts: &[&[u8]]) -> Box<[u8; N]> {
    let mut whole = Box::new([0; N]);
    fill(whole.as_mut_slice(), parts);
    whole
}

/// As [`join`], for parts that are secret.
pub fn join_secret<const N: usize>(parts: &[&[u8]]) -> Box<Zeroizing<[u8; N]>> {
    let mut whole = Box::new(Zeroizing::new([0; N]));
    fill(whole.as_mut_slice(), parts);
    whole
}

fn fill(whole: &mut [u8], parts: &[&[u8]]) {
    let bytes = parts.iter().copied().flatten();
    whole.iter_mut().zip(bytes).for_each(|(slot, byte)| *slot = *byte);
}

/// The `N` bytes at `AT`. A field outside `whole` does not compile.
pub fn part<const AT: usize, const N: usize, const LEN: usize>(whole: &[u8; LEN]) -> [u8; N] {
    const { assert!(AT + N <= LEN) };
    let mut field = [0; N];
    field.iter_mut().zip(whole.iter().skip(AT)).for_each(|(slot, byte)| *slot = *byte);
    field
}

/// Takes fields from the front. Nothing it does allocates.
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// Reads from the first byte.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Reads what [`save`] wrote for the same kind of record.
    pub fn of_record(record: &'a Record, kind: Kind) -> Option<Self> {
        let mut reader = Self(record.as_bytes());
        (*reader.take()? == [RECORD_VERSION, kind as u8]).then_some(reader)
    }

    /// Reads a record of this kind that holds what `read` takes, and nothing more.
    pub fn whole<T>(
        record: &'a Record,
        kind: Kind,
        read: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Option<T> {
        let mut reader = Self::of_record(record, kind)?;
        let value = read(&mut reader)?;
        reader.finish()?;
        Some(value)
    }

    /// The next `N` bytes.
    pub fn take<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        let (field, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(field)
    }

    /// The next `N` bytes, which are secret.
    pub fn secret<const N: usize>(&mut self) -> Option<Zeroizing<[u8; N]>> {
        self.take().map(|bytes| Zeroizing::new(*bytes))
    }

    /// The next big-endian number.
    pub fn number(&mut self) -> Option<u32> {
        self.take().map(|bytes| u32::from_be_bytes(*bytes))
    }

    /// The next byte, if it is 0 or 1.
    pub fn flag(&mut self) -> Option<bool> {
        match self.take()? {
            [0] => Some(false),
            [1] => Some(true),
            _ => None,
        }
    }

    /// The next day, if it has already come.
    pub fn day_until(&mut self, today: SlotDay) -> Option<SlotDay> {
        self.number().map(SlotDay::new).filter(|day| *day <= today)
    }

    /// Everything that is left, as the record that it was.
    pub fn record(&mut self) -> Record {
        Record::new(Zeroizing::new(mem::take(&mut self.0).into()))
    }

    /// Nothing may be left over.
    pub fn finish(self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// Version of the saved forms, ours and never on the network.
const RECORD_VERSION: u8 = 1;

/// Which saved form a record holds, so that one is never read as another.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Kind {
    /// Keys of the replier before the handshake.
    Replier = 1,
    /// Keys of an invitation.
    Invitation = 2,
    /// State of a session.
    Session = 3,
    /// Invitation at the inviter, with its keys.
    IssuedInvitation = 4,
    /// Invitation at the replier, with its keys.
    PreparedReplier = 5,
    /// Reply card of an invitation, after the keys are gone.
    ShownCard = 6,
    /// A contact with its session.
    Contact = 7,
}

/// Where a saved form is written.
pub trait Sink {
    /// Adds bytes at the end.
    fn put(&mut self, bytes: &[u8]);

    /// Adds a big-endian number.
    fn number(&mut self, number: u32) {
        self.put(&number.to_be_bytes());
    }

    /// Adds a byte, 0 or 1.
    fn flag(&mut self, flag: bool) {
        self.put(&[u8::from(flag)]);
    }

    /// Adds a day.
    fn day(&mut self, day: SlotDay) {
        self.number(day.get());
    }
}

/// Counts what would be written.
struct Length(usize);

impl Sink for Length {
    fn put(&mut self, bytes: &[u8]) {
        self.0 = self.0.saturating_add(bytes.len());
    }
}

impl Sink for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// Runs `write` twice: first to measure, then to fill a buffer that never grows.
/// Growing would leave secrets in the freed blocks (trap R06).
pub fn save(kind: Kind, write: impl Fn(&mut dyn Sink)) -> Record {
    let prefix = [RECORD_VERSION, kind as u8];
    let mut length = Length(prefix.len());
    write(&mut length);
    let mut bytes = Zeroizing::new(Vec::with_capacity(length.0));
    bytes.put(&prefix);
    write(&mut *bytes);
    Record::new(Zeroizing::new(mem::take(&mut *bytes).into_boxed_slice()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_record_is_read_only_as_what_it_is() {
        let record = save(Kind::Replier, |sink| sink.number(7));
        assert_eq!(record.as_bytes(), [1, 1, 0, 0, 0, 7]);
        assert!(Reader::of_record(&record, Kind::Session).is_none());
        let mut reader = Reader::of_record(&record, Kind::Replier).unwrap();
        assert_eq!(reader.number(), Some(7));
        assert_eq!(reader.finish(), Some(()));
    }

    #[test]
    fn a_reader_refuses_missing_bytes_other_flags_and_days_to_come() {
        assert_eq!(Reader::new(&[0; 3]).number(), None);
        assert_eq!(Reader::new(&[2]).flag(), None);
        assert_eq!(Reader::new(&[0, 0, 0, 9]).day_until(SlotDay::new(8)), None);
        assert_eq!(Reader::new(&[0]).finish(), None);
    }
}
