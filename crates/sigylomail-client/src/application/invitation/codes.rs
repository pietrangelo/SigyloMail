//! The codes that people scan and compare: their fields, with the checksums and
//! the derivation that need a port.

use zeroize::Zeroizing;

use super::ports::InvitationSchedule;
use crate::core::{
    invitation::{
        card::ReplyCard,
        layout::{INVITATION_LEN, REPLY_CARD_LEN},
        offered::Invitation,
        outcome::{MalformedCard, MalformedInvitation},
        safety::SafetyCode,
    },
    session::{
        codec::join_secret,
        outcome::SuiteFailure,
        values::{AuthHash, DhPublic, OobSecret, TranscriptHash},
    },
};

impl Invitation {
    /// Reads a scanned or received invitation.
    ///
    /// # Errors
    ///
    /// [`MalformedInvitation`], whichever of length, checksum, version, flags and
    /// expiry day is wrong (SW-130, SW-139).
    pub fn parse(
        suite: &impl InvitationSchedule,
        bytes: &[u8],
    ) -> Result<Self, MalformedInvitation> {
        checked_head(bytes, |head| suite.invitation_checksum(head))
            .and_then(Self::read)
            .ok_or(MalformedInvitation)
    }

    /// The bytes of the QR code or of the link.
    #[must_use]
    pub fn encode(&self, suite: &impl InvitationSchedule) -> Box<Zeroizing<[u8; INVITATION_LEN]>> {
        let head = self.head();
        join_secret(&[head.as_slice(), &suite.invitation_checksum(&head)])
    }

    /// `oob_secret`: `inv`, mixed with `conf` if there is a card.
    pub(super) fn oob_secret(
        &self,
        suite: &impl InvitationSchedule,
        card: Option<&ReplyCard>,
    ) -> OobSecret {
        match card {
            Some(card) => suite.in_person_secret(&self.secret, &card.secret),
            None => OobSecret::new(Zeroizing::new(*self.secret.as_bytes())),
        }
    }
}

impl ReplyCard {
    /// Reads a scanned card. `auth` tells the card of another invitation apart.
    ///
    /// # Errors
    ///
    /// [`MalformedCard`], whichever of length, checksum and version is wrong (SW-141).
    pub fn parse(
        suite: &impl InvitationSchedule,
        bytes: &[u8],
        auth: &AuthHash,
    ) -> Result<Self, MalformedCard> {
        checked_head(bytes, |head| suite.card_checksum(head, auth))
            .and_then(Self::read)
            .ok_or(MalformedCard)
    }

    /// The bytes of the QR code.
    #[must_use]
    pub fn encode(
        &self,
        suite: &impl InvitationSchedule,
        auth: &AuthHash,
    ) -> Box<Zeroizing<[u8; REPLY_CARD_LEN]>> {
        let head = self.head();
        join_secret(&[head.as_slice(), &suite.card_checksum(&head, auth)])
    }

    /// Whether its hash is that of these two keys, in constant time.
    pub(super) fn is_of(
        &self,
        suite: &impl InvitationSchedule,
        identity: &DhPublic,
        ephemeral: &DhPublic,
    ) -> bool {
        self.digest.matches(&suite.card_digest(identity, ephemeral))
    }
}

impl SafetyCode {
    /// The code of the session with this transcript (SW-133).
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: never a code that was not derived.
    pub fn of(suite: &impl InvitationSchedule, th: &TranscriptHash) -> Result<Self, SuiteFailure> {
        suite.safety_bytes(th).map(|t| Self::from_bytes(&t))
    }
}

/// The first `N` bytes of a code, if exactly their checksum follows. The length is
/// judged before anything is computed (trap A01).
fn checked_head<const N: usize>(
    bytes: &[u8],
    checksum: impl FnOnce(&[u8; N]) -> [u8; 4],
) -> Option<&[u8; N]> {
    let (head, found) = bytes.split_first_chunk()?;
    let found: &[u8; 4] = found.try_into().ok()?;
    (checksum(head) == *found).then_some(head)
}
