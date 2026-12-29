use thiserror::Error;

use crate::{
    epoch::Epoch,
    layout::{BODY_LEN, FRAME_LEN, ROUTING_LEN},
};

/// Names the whole cryptographic suite: there is no flag to weaken it.
const VERSION: u8 = 1;
/// No flag is defined: one visible here would sort users into groups.
const FLAGS: u8 = 0;
const RESERVED: [u8; 2] = [0; 2];

/// A frame as it appears on the wire, borrowed from the receive buffer.
///
/// `routing` and `body` are opaque here. A parsed frame is well formed, not
/// authentic: only a [`FrameOpener`](crate::FrameOpener) can tell the latter.
#[derive(Clone, Copy, Debug)]
pub struct Frame<'a> {
    /// Epoch the frame was built for.
    pub epoch: Epoch,
    /// Layered routing header, MAC included.
    pub routing: &'a [u8; ROUTING_LEN],
    /// Encrypted body.
    pub body: &'a [u8; BODY_LEN],
}

/// Why some bytes are not a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum FrameError {
    /// Frames have exactly one size.
    #[error("frame is {actual} bytes long instead of {FRAME_LEN}")]
    WrongLength {
        /// Length received.
        actual: usize,
    },
    /// The version is not the one this crate speaks.
    #[error("unsupported version {0}")]
    UnsupportedVersion(u8),
    /// A flag without a meaning is set.
    #[error("unsupported flags {0:#010b}")]
    UnsupportedFlags(u8),
    /// The reserved bytes must be zero.
    #[error("reserved bytes are not zero")]
    ReservedNotZero,
}

impl<'a> Frame<'a> {
    /// Reads a frame without copying it.
    ///
    /// # Errors
    ///
    /// Any deviation from the canonical encoding is a [`FrameError`].
    pub fn parse(bytes: &'a [u8]) -> Result<Self, FrameError> {
        let wrong_length = FrameError::WrongLength { actual: bytes.len() };
        let (&[version], rest) = bytes.split_first_chunk().ok_or(wrong_length)?;
        let (&[flags], rest) = rest.split_first_chunk().ok_or(wrong_length)?;
        let (&reserved, rest) = rest.split_first_chunk().ok_or(wrong_length)?;
        let (&epoch, rest) = rest.split_first_chunk().ok_or(wrong_length)?;
        let (routing, rest) = rest.split_first_chunk().ok_or(wrong_length)?;
        let body = rest.try_into().map_err(|_| wrong_length)?;

        if version != VERSION {
            return Err(FrameError::UnsupportedVersion(version));
        }
        if flags != FLAGS {
            return Err(FrameError::UnsupportedFlags(flags));
        }
        if reserved != RESERVED {
            return Err(FrameError::ReservedNotZero);
        }
        Ok(Self { epoch: Epoch::new(u32::from_be_bytes(epoch)), routing, body })
    }

    /// Writes the frame in its only valid encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Box<[u8; FRAME_LEN]> {
        let epoch = self.epoch.get().to_be_bytes();
        let fields = [VERSION, FLAGS]
            .iter()
            .chain(&RESERVED)
            .chain(&epoch)
            .chain(self.routing)
            .chain(self.body);
        let mut bytes = Box::new([0; FRAME_LEN]);
        for (slot, byte) in bytes.iter_mut().zip(fields) {
            *slot = *byte;
        }
        bytes
    }
}
