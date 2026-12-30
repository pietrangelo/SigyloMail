use std::fmt;

use sigylowire_core::SlotDay;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{
    expiry::Expiry,
    layout::{INVITATION_HEAD_LEN, VERSION},
    values::{InvitationSecret, Mode},
};
use crate::core::session::{
    codec::{Reader, join_secret},
    values::AuthHash,
};

/// What the QR code or the link carries (RFC 0001, §7.2). Whoever has it can
/// reply: no `Clone`, no `==`, and a `Debug` that shows nothing.
pub struct Invitation {
    pub(crate) mode: Mode,
    pub(crate) expiry: Expiry,
    pub(crate) secret: InvitationSecret,
    pub(crate) auth: AuthHash,
}

impl Invitation {
    /// Reads the fields before the checksum, which the caller has verified.
    pub(crate) fn read(head: &[u8; INVITATION_HEAD_LEN]) -> Option<Self> {
        let mut reader = Reader::new(head);
        let [version, flags] = *reader.take()?;
        if version != VERSION {
            return None;
        }
        let invitation = Self {
            mode: Mode::from_flags(flags)?,
            expiry: Expiry::new(SlotDay::new(reader.number()?))?,
            secret: InvitationSecret::new(reader.secret()?),
            auth: AuthHash::new(*reader.take()?),
        };
        reader.finish()?;
        Some(invitation)
    }

    /// The fields before the checksum.
    pub(crate) fn head(&self) -> Box<Zeroizing<[u8; INVITATION_HEAD_LEN]>> {
        join_secret(&[
            &self.version_and_flags(),
            &self.expiry().get().to_be_bytes(),
            self.secret.as_bytes(),
            self.auth.as_bytes(),
        ])
    }

    /// The first two bytes, which `auth_hash` covers too.
    pub(crate) fn version_and_flags(&self) -> [u8; 2] {
        self.mode.version_and_flags()
    }

    /// Whether the two carry the same fields, in constant time.
    pub(crate) fn matches(&self, other: &Self) -> bool {
        self.head().ct_eq(&**other.head()).into()
    }

    /// How it travels.
    #[must_use]
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The last day on which it can be used.
    #[must_use]
    pub fn expiry(&self) -> SlotDay {
        self.expiry.day()
    }

    /// `D0`, the first day of the flows of the conversation (SW-137).
    #[must_use]
    pub fn first_day(&self) -> SlotDay {
        self.expiry.first_day()
    }
}

impl fmt::Debug for Invitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invitation(<redacted>)")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// The table of RFC 0001, §7.2, without the checksum.
    fn by_the_table(flags: u8, expiry: u32) -> [u8; 70] {
        [&[1, flags][..], &expiry.to_be_bytes(), &[0xb1; 32], &[0xb2; 32]]
            .concat()
            .try_into()
            .unwrap()
    }

    #[test]
    fn an_invitation_has_the_fields_of_the_table_in_order() {
        for (flags, mode) in [(0, Mode::Remote), (1, Mode::InPerson)] {
            let invitation = Invitation::read(&by_the_table(flags, 0x0102_0304)).unwrap();
            assert_eq!(invitation.mode(), mode);
            assert_eq!(invitation.expiry(), SlotDay::new(0x0102_0304));
            assert_eq!(invitation.first_day(), SlotDay::new(0x0102_0304 - 30));
            assert_eq!(invitation.secret.as_bytes(), &[0xb1; 32]);
            assert_eq!(invitation.auth, AuthHash::new([0xb2; 32]));
            assert_eq!(invitation.version_and_flags(), [1, flags]);
            assert_eq!(**invitation.head(), by_the_table(flags, 0x0102_0304));
        }
    }

    /// Trap R03.
    #[test]
    fn an_invitation_never_shows_itself() {
        let invitation = Invitation::read(&by_the_table(0, 129)).unwrap();
        assert_eq!(format!("{invitation:?}"), "Invitation(<redacted>)");
    }

    mod adversary {
        use super::*;

        /// SW-130, SW-139.
        #[test]
        fn another_version_other_flags_and_an_expiry_day_below_30_are_refused() {
            assert!(Invitation::read(&by_the_table(1, 30)).is_some());
            for version in (0..=0xff).filter(|version| *version != 1) {
                let mut head = by_the_table(1, 30);
                head[0] = version;
                assert!(Invitation::read(&head).is_none(), "version {version}");
            }
            for flags in 2..=0xff {
                assert!(Invitation::read(&by_the_table(flags, 30)).is_none(), "flags {flags}");
            }
            for expiry in [0, 1, 29] {
                assert!(Invitation::read(&by_the_table(1, expiry)).is_none(), "day {expiry}");
            }
        }
    }
}
