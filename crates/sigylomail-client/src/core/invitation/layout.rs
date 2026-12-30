//! Sizes and limits of RFC 0001, §7.2. They are written nowhere else.

use crate::core::session::layout::BLOCK_LEN;

/// What the QR code or the link of an invitation carries.
pub const INVITATION_LEN: usize = 74;
/// An invitation without its checksum.
pub const INVITATION_HEAD_LEN: usize = 70;
/// The QR code with which the replier answers in person.
pub const REPLY_CARD_LEN: usize = 69;
/// A reply card without its checksum.
pub const CARD_HEAD_LEN: usize = 65;
/// `ra | block`, the message that the inviter deposits every day.
pub const OFFER_LEN: usize = 32 + BLOCK_LEN;

/// The first byte of an invitation and of a reply card.
pub const VERSION: u8 = 0x01;
/// What takes the place of the offer once a reply is accepted (SW-147).
pub const USED_MARKER: &[u8; 24] = b"SigyloWire/1/invite-used";
/// From `D0` to the expiry day, which is never lower.
pub const DAYS_FROM_FIRST: u32 = 30;
/// From the day of issue to the latest expiry day (SW-130).
pub const MAX_DAYS_FROM_ISSUE: u32 = 29;

#[cfg(test)]
mod tests {
    use super::*;

    /// The two tables of RFC 0001, §7.2.
    #[test]
    fn the_fields_add_up_to_the_sizes_of_the_specification() {
        assert_eq!(INVITATION_HEAD_LEN, 2 + 4 + 32 + 32);
        assert_eq!(INVITATION_LEN, INVITATION_HEAD_LEN + 4);
        assert_eq!(CARD_HEAD_LEN, 1 + 32 + 32);
        assert_eq!(REPLY_CARD_LEN, CARD_HEAD_LEN + 4);
        assert_eq!(OFFER_LEN, 1_668);
    }
}
