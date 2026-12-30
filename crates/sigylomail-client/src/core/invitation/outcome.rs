//! What an invitation answers when it does not accept. None of it reaches the network.

use thiserror::Error;

use crate::core::session::outcome::{ReceiveError, Refusal, ReplyError, SuiteFailure};

/// The bytes are not an invitation of this version. It does not say why.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("malformed invitation")]
pub struct MalformedInvitation;

/// The bytes are not a reply card for this invitation. It does not say why.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("malformed reply card")]
pub struct MalformedCard;

/// No invitation can be issued today with this expiry day (SW-130).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("invalid expiry day")]
pub struct InvalidExpiry;

/// Why a scanned card changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum CardRefusal {
    /// The day after the expiry day has ended (SW-132).
    #[error("the invitation is over")]
    Over,
    /// A remote invitation has no card.
    #[error("the invitation is remote")]
    Remote,
    /// Cards are taken only from the camera (SW-139).
    #[error("the card does not come from the camera")]
    NotFromCamera,
    /// Wrong version, length or checksum, or the card of another invitation (SW-141).
    #[error("malformed reply card")]
    Malformed,
}

/// Why a reply opens no session. The invitation is not consumed (SW-132).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum RefusedReply {
    /// The day after the expiry day has ended (SW-132).
    #[error("the invitation is over")]
    Over,
    /// In person, no reply is accepted before the card.
    #[error("no reply card scanned yet")]
    NoCardYet,
    /// `IK_B` and `EK_B` are not those of the card.
    #[error("the keys are not those of the reply card")]
    NotTheCard,
    /// Not an envelope, or not of step 0.
    #[error("not a reply to an invitation")]
    NotAReply,
    /// The handshake failed: whoever wrote it does not have the secrets.
    #[error(transparent)]
    Handshake(Refusal),
    /// A library failed, and nobody knows whether the reply is genuine. There must be no
    /// ACK_DELETE: the same reply may open the session at the next try.
    #[error(transparent)]
    Suite(SuiteFailure),
}

impl From<ReceiveError> for RefusedReply {
    fn from(error: ReceiveError) -> Self {
        match error {
            ReceiveError::Refused(refusal) => Self::Handshake(refusal),
            ReceiveError::Suite(failure) => Self::Suite(failure),
        }
    }
}

/// Why the replier does not take an invitation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum RefusedInvitation {
    /// The bytes are wrong.
    #[error("malformed invitation")]
    Malformed,
    /// In person only the camera is a source (SW-139).
    #[error("the invitation does not come from the camera")]
    NotFromCamera,
    /// Today is before `D0` or after the expiry day (SW-130).
    #[error("the invitation is not valid today")]
    OutOfDays,
}

/// Why a message read in `inv/A` starts nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum RefusedOffer {
    /// Today is before `D0` or after the expiry day (SW-130).
    #[error("the invitation is not valid today")]
    OutOfDays,
    /// Neither the marker nor `ra | block`: wrong length, or a block that is
    /// authentic but not of this version.
    #[error("malformed offer")]
    Malformed,
    /// `auth_hash` does not match (SW-130).
    #[error("offer not authentic")]
    NotAuthentic,
    /// The block is that of the invitation, but the handshake refuses its keys, or a
    /// library failed.
    #[error(transparent)]
    Handshake(#[from] ReplyError),
}
