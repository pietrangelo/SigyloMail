use std::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{
    layout::{CARD_HEAD_LEN, VERSION},
    values::{CardDigest, CardSecret},
};
use crate::core::session::codec::{Reader, join_secret};

/// The QR code with which the replier answers in person (RFC 0001, §7.2). It has
/// no `Clone`, no `==`, and a `Debug` that shows nothing.
pub struct ReplyCard {
    pub(crate) secret: CardSecret,
    pub(crate) digest: CardDigest,
}

impl ReplyCard {
    /// Reads the fields before the checksum, which the caller has verified.
    pub(crate) fn read(head: &[u8; CARD_HEAD_LEN]) -> Option<Self> {
        let mut reader = Reader::new(head);
        if *reader.take()? != [VERSION] {
            return None;
        }
        let card = Self {
            secret: CardSecret::new(reader.secret()?),
            digest: CardDigest::new(*reader.take()?),
        };
        reader.finish()?;
        Some(card)
    }

    /// The fields before the checksum.
    pub(crate) fn head(&self) -> Box<Zeroizing<[u8; CARD_HEAD_LEN]>> {
        join_secret(&[&[VERSION], self.secret.as_bytes(), self.digest.as_bytes()])
    }

    /// Whether the two carry the same fields, in constant time.
    pub(crate) fn matches(&self, other: &Self) -> bool {
        self.head().ct_eq(&**other.head()).into()
    }
}

impl fmt::Debug for ReplyCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReplyCard(<redacted>)")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// The table of RFC 0001, §7.2, without the checksum.
    fn by_the_table() -> [u8; 65] {
        [&[1][..], &[0xc1; 32], &[0xc2; 32]].concat().try_into().unwrap()
    }

    #[test]
    fn a_card_has_the_fields_of_the_table_in_order() {
        let card = ReplyCard::read(&by_the_table()).unwrap();
        assert_eq!(card.secret.as_bytes(), &[0xc1; 32]);
        assert_eq!(card.digest, CardDigest::new([0xc2; 32]));
        assert_eq!(**card.head(), by_the_table());
    }

    /// Trap R03.
    #[test]
    fn a_card_never_shows_itself() {
        let card = ReplyCard::read(&by_the_table()).unwrap();
        assert_eq!(format!("{card:?}"), "ReplyCard(<redacted>)");
    }

    mod adversary {
        use super::*;

        /// SW-141.
        #[test]
        fn every_other_version_is_refused() {
            assert!(ReplyCard::read(&by_the_table()).is_some());
            for version in (0..=0xff).filter(|version| *version != 1) {
                let mut head = by_the_table();
                head[0] = version;
                assert!(ReplyCard::read(&head).is_none(), "version {version}");
            }
        }
    }
}
