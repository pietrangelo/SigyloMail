//! What a session answers when it does not accept.

use thiserror::Error;

/// Which side of the invitation a session belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Alice: sends the odd steps.
    Inviter,
    /// Bruno: sends the even steps.
    Replier,
}

/// Why a session refuses an envelope. It never reaches the network (SW-124).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum Refusal {
    /// The step is right, but no key is left for a position already passed.
    #[error("envelope already seen")]
    Duplicate {
        /// Our last envelope must go out again: the peer may not have it.
        deposit_again: bool,
    },
    /// Every other cause. The client shows a notice.
    #[error("envelope of another state of this session")]
    Diverged,
}

/// A cryptographic library refused to work. It does not say which one, nor why.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("cryptographic suite failure")]
pub struct SuiteFailure;

/// Why an envelope was not opened. The state is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ReceiveError {
    /// The envelope is refused.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// A library failed. It is neither of the two refusals.
    #[error(transparent)]
    Suite(#[from] SuiteFailure),
}

/// Why nothing was encrypted. The state is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum SendError {
    /// The step is full: only a message of the peer opens the next one (SW-119).
    #[error("the step is full and waits for a reply")]
    AwaitingReply,
    /// A library failed.
    #[error(transparent)]
    Suite(#[from] SuiteFailure),
}

/// Why there is no reply to an invitation, and no session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ReplyError {
    /// The block has a key that must not be used.
    #[error("invalid public block")]
    InvalidBlock,
    /// A library failed.
    #[error(transparent)]
    Suite(#[from] SuiteFailure),
}

/// An X25519 agreement gave 32 zero bytes (SW-111).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("the peer's key contributes nothing")]
pub struct NonContributory;

/// An ML-KEM key fails the modulus check of FIPS 203 (SW-110, SW-123).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("invalid ML-KEM public key")]
pub struct InvalidKemPublic;

/// Why a cipher did not open an envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum OpenError {
    /// The tag is wrong. Nothing was decrypted.
    #[error("envelope not authentic")]
    NotAuthentic,
    /// A library failed.
    #[error(transparent)]
    Suite(#[from] SuiteFailure),
}

/// The bytes are not a public block of this version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("malformed public block")]
pub struct MalformedBlock;

/// The bytes are not an envelope of this version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("malformed envelope")]
pub struct MalformedEnvelope;

/// The saved bytes are not what this version writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("corrupt saved state")]
pub struct CorruptRecord;

/// SW-124: an agreement that gives zeros is the fault of whoever sent the key.
impl From<NonContributory> for ReceiveError {
    fn from(_: NonContributory) -> Self {
        Self::Refused(Refusal::Diverged)
    }
}

/// SW-124.
impl From<MalformedEnvelope> for ReceiveError {
    fn from(_: MalformedEnvelope) -> Self {
        Self::Refused(Refusal::Diverged)
    }
}

/// SW-123, SW-124.
impl From<InvalidKemPublic> for ReceiveError {
    fn from(_: InvalidKemPublic) -> Self {
        Self::Refused(Refusal::Diverged)
    }
}

/// SW-124: a library that fails is not the fault of the envelope.
impl From<OpenError> for ReceiveError {
    fn from(error: OpenError) -> Self {
        match error {
            OpenError::NotAuthentic => Self::Refused(Refusal::Diverged),
            OpenError::Suite(failure) => Self::Suite(failure),
        }
    }
}

/// SW-111.
impl From<NonContributory> for ReplyError {
    fn from(_: NonContributory) -> Self {
        Self::InvalidBlock
    }
}

/// SW-110.
impl From<InvalidKemPublic> for ReplyError {
    fn from(_: InvalidKemPublic) -> Self {
        Self::InvalidBlock
    }
}
