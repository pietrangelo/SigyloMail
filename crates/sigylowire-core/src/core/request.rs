use thiserror::Error;

use super::{
    layout::{REQUEST_BODY_LEN, REQUEST_LEN, SURB_LEN},
    plaintext::Plaintext,
};

/// What a client asks of a mailbox.
///
/// It sits inside the encrypted payload, so forwarding hops cannot see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Command {
    /// Leave a blob in a slot.
    Deposit = 1,
    /// Read a slot, real or dummy.
    Fetch = 2,
    /// Confirm a read and delete.
    AckDelete = 3,
    /// Learn the network's current epoch.
    EpochSync = 4,
}

impl Command {
    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Deposit),
            2 => Some(Self::Fetch),
            3 => Some(Self::AckDelete),
            4 => Some(Self::EpochSync),
            _ => None,
        }
    }
}

/// The command is unknown or the reserved bytes are not zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("malformed request")]
pub struct MalformedRequest;

/// An authentic request, always of the same size:
/// `command (1) | reserved (3) | reply block | body`.
///
/// Only the command can be wrong. The reply block stays readable in that case
/// too, because the mailbox answers a malformed request with a refusal.
#[derive(Debug)]
pub struct Request(Plaintext<REQUEST_LEN>);

impl Request {
    /// Builds a request.
    #[must_use]
    pub fn new(command: Command, surb: &[u8; SURB_LEN], body: &[u8; REQUEST_BODY_LEN]) -> Self {
        Self(Plaintext::from_parts(&[[command as u8, 0, 0, 0].as_slice(), surb, body]))
    }

    /// Reads a request from an authenticated payload.
    #[must_use]
    pub const fn from_plaintext(plaintext: Plaintext<REQUEST_LEN>) -> Self {
        Self(plaintext)
    }

    /// The encoded request.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; REQUEST_LEN] {
        self.0.as_bytes()
    }

    /// What is asked.
    ///
    /// # Errors
    ///
    /// [`MalformedRequest`]: the mailbox refuses it.
    pub fn command(&self) -> Result<Command, MalformedRequest> {
        match self.as_bytes() {
            [code, 0, 0, 0, ..] => Command::from_code(*code).ok_or(MalformedRequest),
            _ => Err(MalformedRequest),
        }
    }

    /// How to answer.
    #[must_use]
    pub fn surb(&self) -> &[u8] {
        self.surb_and_body().0
    }

    /// The command's argument.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        self.surb_and_body().1
    }

    fn surb_and_body(&self) -> (&[u8], &[u8]) {
        let [_, _, _, _, rest @ ..] = self.as_bytes();
        // Cannot panic: `rest` is `SURB_LEN + REQUEST_BODY_LEN` long.
        rest.split_at(SURB_LEN)
    }
}
