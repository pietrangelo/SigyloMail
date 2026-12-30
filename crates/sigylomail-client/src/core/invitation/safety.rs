use std::fmt;

/// The 60 digits that two contacts compare (SW-133). It is not a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyCode([u8; 60]);

impl SafetyCode {
    /// The digits of the 60 bytes `t`: each 5 bytes, as a big-endian integer
    /// modulo 100000, give 5 digits.
    pub(crate) fn from_bytes(t: &[u8; 60]) -> Self {
        let mut digits = [0; 60];
        for (group, bytes) in digits.as_chunks_mut::<5>().0.iter_mut().zip(t.as_chunks::<5>().0) {
            let mut number =
                bytes.iter().fold(0_u64, |number, byte| number << 8 | u64::from(*byte));
            // The last five decimal digits are the remainder by 100000.
            for digit in group.iter_mut().rev() {
                *digit = (number % 10) as u8;
                number /= 10;
            }
        }
        Self(digits)
    }

    /// The digits, each from 0 to 9.
    #[must_use]
    pub fn digits(&self) -> &[u8; 60] {
        &self.0
    }
}

/// 12 groups of 5 digits, separated by a space.
impl fmt::Display for SafetyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, digit) in self.0.iter().enumerate() {
            let space = if at != 0 && at.is_multiple_of(5) { " " } else { "" };
            write!(f, "{space}{digit}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    /// Twelve groups worked out by hand, in the order of the bytes.
    const GROUPS: [([u8; 5], &str); 12] = [
        ([0, 0, 0, 0, 7], "00007"),
        // 100000 and 99999.
        ([0, 0, 1, 0x86, 0xa0], "00000"),
        ([0, 0, 1, 0x86, 0x9f], "99999"),
        // 2^40 - 1 = 1099511627775.
        ([0xff; 5], "27775"),
        // 2^32 = 4294967296: the first byte counts.
        ([1, 0, 0, 0, 0], "67296"),
        ([0, 0, 0, 0x30, 0x39], "12345"),
        ([0, 0, 0, 0x03, 0xe8], "01000"),
        ([0; 5], "00000"),
        ([0, 0, 0, 1, 0], "00256"),
        ([0, 0, 1, 0, 0], "65536"),
        ([0, 1, 0, 0, 0], "77216"),
        ([0, 0, 0, 0, 0xff], "00255"),
    ];

    fn code() -> SafetyCode {
        let bytes = GROUPS.map(|(bytes, _)| bytes).concat();
        SafetyCode::from_bytes(&bytes.try_into().unwrap())
    }

    /// SW-133.
    #[test]
    fn every_group_keeps_its_place_and_its_leading_zeros() {
        let text = GROUPS.map(|(_, digits)| digits);
        assert_eq!(code().to_string(), text.join(" "));
        let digits: Vec<u8> = text.concat().bytes().map(|digit| digit - b'0').collect();
        assert_eq!(code().digits()[..], digits);
    }

    mod adversary {
        use super::*;

        /// SW-134: whoever compares sees a difference in any single group.
        #[test]
        fn a_change_in_one_group_changes_that_group_only() {
            for changed in 0..12 {
                let mut t = [0; 60];
                *t.get_mut(changed * 5 + 4).unwrap() = 1;
                let expected: Vec<&str> =
                    (0..12).map(|group| if group == changed { "00001" } else { "00000" }).collect();
                assert_eq!(SafetyCode::from_bytes(&t).to_string(), expected.join(" "));
            }
        }
    }
}
