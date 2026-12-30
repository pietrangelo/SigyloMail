use std::fmt;

use zeroize::Zeroizing;

/// Secret state in its saved form, wiped on drop. Its encoding is ours and never
/// leaves the device. The same state always gives the same bytes.
pub struct Record(Zeroizing<Box<[u8]>>);

impl Record {
    /// Takes ownership of saved bytes. Whoever imports them judges them.
    #[must_use]
    pub fn new(bytes: Zeroizing<Box<[u8]>>) -> Self {
        Self(bytes)
    }

    /// The bytes to seal and save.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Record(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trap R03.
    #[test]
    fn a_record_gives_its_bytes_back_and_never_shows_them() {
        let record = Record::new(Zeroizing::new(vec![0xab; 40].into_boxed_slice()));
        assert_eq!(record.as_bytes(), [0xab; 40]);
        assert_eq!(format!("{record:?}"), "Record(<redacted>)");
    }
}
