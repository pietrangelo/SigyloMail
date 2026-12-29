use crate::padding::{PaddedBlock, PaddingError};

/// What a client asks of the node that delivers its frame.
///
/// It sits inside the encrypted body, so forwarding hops cannot see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Command {
    /// Leave a message in a slot.
    Deposit = 1,
    /// Read a slot, real or dummy.
    Fetch = 2,
    /// Confirm a read and delete.
    Acknowledge = 3,
    /// Learn the network's current epoch.
    EpochSync = 4,
}

impl Command {
    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Deposit),
            2 => Some(Self::Fetch),
            3 => Some(Self::Acknowledge),
            4 => Some(Self::EpochSync),
            _ => None,
        }
    }
}

/// Builds the padded plaintext of a request: `command (1) | payload`.
///
/// # Errors
///
/// [`PaddingError::ContentTooLong`] if command and payload exceed one block.
pub fn encode_request(command: Command, payload: &[u8]) -> Result<PaddedBlock, PaddingError> {
    PaddedBlock::pad_parts(&[command as u8], payload)
}
