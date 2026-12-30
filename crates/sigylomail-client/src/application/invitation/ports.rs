use sigylowire_core::SlotDay;

use crate::core::{
    invitation::{
        layout::{CARD_HEAD_LEN, INVITATION_HEAD_LEN},
        values::{CardDigest, CardSecret, InvitationFlowSecret, InvitationSecret, InviterRandom},
    },
    session::{
        layout::BLOCK_LEN,
        outcome::SuiteFailure,
        record::Record,
        values::{AuthHash, DhPublic, OobSecret, TranscriptHash},
    },
};

/// Port: the digests and derivations of RFC 0001, §7.2, one method each. The labels
/// are written only in the implementer.
pub trait InvitationSchedule {
    /// The first 4 bytes of the SHA-256 of `head`.
    fn invitation_checksum(&self, head: &[u8; INVITATION_HEAD_LEN]) -> [u8; 4];

    /// `auth_hash`, over every field in the order of the arguments.
    fn auth_hash(
        &self,
        version_and_flags: [u8; 2],
        expiry: SlotDay,
        ra: &InviterRandom,
        block: &[u8; BLOCK_LEN],
    ) -> AuthHash;

    /// The hash of `IK_B` and `EK_B` in the reply card.
    fn card_digest(&self, identity: &DhPublic, ephemeral: &DhPublic) -> CardDigest;

    /// The first 4 bytes of the SHA-256 of `head | auth_hash`.
    fn card_checksum(&self, head: &[u8; CARD_HEAD_LEN], auth: &AuthHash) -> [u8; 4];

    /// `oob_secret` of an in-person invitation.
    fn in_person_secret(&self, inv: &InvitationSecret, conf: &CardSecret) -> OobSecret;

    /// `pinv`.
    fn flow_secret(&self, inv: &InvitationSecret) -> InvitationFlowSecret;

    /// The 60 bytes `t` of the safety code (SW-133).
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: never bytes that were not derived.
    fn safety_bytes(&self, th: &TranscriptHash) -> Result<[u8; 60], SuiteFailure>;
}

/// Port: one transaction of one invitation. The caller builds it knowing which.
pub trait InvitationStore {
    /// Why the save failed.
    type Error: ::core::error::Error;

    /// Carries out the whole change, durably, or nothing.
    ///
    /// # Errors
    ///
    /// An error means that nothing was saved. If that is not certain, the
    /// implementer must not return: the invitation is loaded again from the store.
    fn commit(&mut self, change: InvitationChange<'_>) -> Result<(), Self::Error>;

    /// What the replier has already done with the invitation that has this `pinv`,
    /// if anything (SW-140).
    ///
    /// # Errors
    ///
    /// An error means that it is not known. It is never reported as `None`.
    fn known(&self, flows: &InvitationFlowSecret) -> Result<Option<Known>, Self::Error>;
}

/// An invitation that the replier has seen before.
pub enum Known {
    /// Its keys are saved: the record of the last `Prepared`.
    Prepared(Record),
    /// The single handshake was made, and the keys are gone (SW-132). The record of the
    /// card is there until the first valid message of the inviter (SW-142), and never
    /// if the invitation is remote.
    Answered(Option<Record>),
}

/// What one transaction saves.
pub enum InvitationChange<'a> {
    /// A new invitation at the inviter, before anyone sees it.
    Issued(&'a Record),
    /// The same invitation, now with the card that it accepts.
    CardScanned(&'a Record),
    /// Delete the record. Only what follows remains (SW-141).
    Cancelled {
        /// `pinv`.
        flows: &'a InvitationFlowSecret,
        /// The expiry day.
        expiry: SlotDay,
    },
    /// Keys, `conf` and invitation of the replier, before any card is shown (SW-140).
    Prepared {
        /// `pinv`, by which [`InvitationStore::known`] finds it again.
        flows: &'a InvitationFlowSecret,
        /// The saved form of the [`Replier`](super::Replier).
        replier: &'a Record,
        /// In person, the saved form of its [`ShownCard`](super::ShownCard), in a record
        /// apart: it outlives the other one. The transaction of
        /// [`Effect::Replied`](crate::session::Effect::Replied) leaves it. It goes with
        /// the first valid message of the inviter, and in any case, like the other, at
        /// the end of the day after the expiry day (SW-142).
        card: Option<&'a Record>,
    },
}
