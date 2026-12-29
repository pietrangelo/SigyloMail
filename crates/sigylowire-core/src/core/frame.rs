use std::fmt;

use thiserror::Error;

use super::{
    epoch::Epoch,
    layout::{FRAME_LEN, HEADER_LEN, NODE_ID_LEN, PAYLOAD_LEN, PREFIX_LEN},
};

const VERSION: u8 = 1;
/// Names the whole hybrid post-quantum suite. No flag can weaken it.
const SUITE: u8 = 1;
/// No flag is defined: one visible here would sort users into groups.
const FLAGS: u8 = 0;

/// What a frame is for, as visible on the link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// Travels through the mix network. The only kind allowed between nodes.
    Mix = 1,
    /// Padding on the link between client and gateway: dropped on arrival.
    Pad = 2,
    /// A piece of the epoch document, between client and gateway.
    Directory = 3,
    /// A reply, from gateway to client.
    Deliver = 4,
}

impl Kind {
    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Mix),
            2 => Some(Self::Pad),
            3 => Some(Self::Directory),
            4 => Some(Self::Deliver),
            _ => None,
        }
    }
}

/// A frame as it appears on the wire, borrowed from the receive buffer.
///
/// `dest`, `header` and `payload` are opaque here. A parsed frame is well
/// formed, not authentic: only a [`FrameOpener`](crate::FrameOpener) can tell
/// the latter. `Debug` shows neither the destination nor the opaque bytes.
#[derive(Clone, Copy)]
pub struct Frame<'a> {
    /// What the frame is for.
    pub kind: Kind,
    /// Epoch the frame was built for.
    pub epoch: Epoch,
    /// The node that must open the header. For [`Kind::Deliver`], a reply
    /// identifier instead.
    pub dest: &'a [u8; NODE_ID_LEN],
    /// Nested routing header.
    pub header: &'a [u8; HEADER_LEN],
    /// Encrypted payload.
    pub payload: &'a [u8; PAYLOAD_LEN],
}

impl fmt::Debug for Frame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Frame({:?}, {:?}, <redacted>)", self.kind, self.epoch)
    }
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
    /// The kind is not defined.
    #[error("unknown kind {0}")]
    UnknownKind(u8),
    /// The cryptographic suite is not the one this crate speaks.
    #[error("unsupported suite {0}")]
    UnsupportedSuite(u8),
    /// A flag without a meaning is set.
    #[error("unsupported flags {0:#010b}")]
    UnsupportedFlags(u8),
}

impl<'a> Frame<'a> {
    /// Reads a frame without copying it.
    ///
    /// # Errors
    ///
    /// Any deviation from the canonical encoding is a [`FrameError`].
    pub fn parse(bytes: &'a [u8]) -> Result<Self, FrameError> {
        let wrong_length = FrameError::WrongLength { actual: bytes.len() };
        let (&[version, kind, suite, flags], rest) =
            bytes.split_first_chunk().ok_or(wrong_length)?;
        let (&epoch, rest) = rest.split_first_chunk().ok_or(wrong_length)?;
        let (dest, rest) = rest.split_first_chunk().ok_or(wrong_length)?;
        let (header, rest) = rest.split_first_chunk().ok_or(wrong_length)?;
        let payload = rest.try_into().map_err(|_| wrong_length)?;

        if version != VERSION {
            return Err(FrameError::UnsupportedVersion(version));
        }
        let kind = Kind::from_code(kind).ok_or(FrameError::UnknownKind(kind))?;
        if suite != SUITE {
            return Err(FrameError::UnsupportedSuite(suite));
        }
        if flags != FLAGS {
            return Err(FrameError::UnsupportedFlags(flags));
        }
        let epoch = Epoch::new(u32::from_be_bytes(epoch));
        Ok(Self { kind, epoch, dest, header, payload })
    }

    /// Writes the frame in its only valid encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Box<[u8; FRAME_LEN]> {
        let prefix = self.prefix();
        let fields = prefix.iter().chain(self.dest).chain(self.header).chain(self.payload);
        let mut bytes = Box::new([0; FRAME_LEN]);
        for (slot, byte) in bytes.iter_mut().zip(fields) {
            *slot = *byte;
        }
        bytes
    }

    /// The first bytes of the frame, which every layer authenticates.
    #[must_use]
    pub const fn prefix(&self) -> [u8; PREFIX_LEN] {
        let [e0, e1, e2, e3] = self.epoch.get().to_be_bytes();
        [VERSION, self.kind as u8, SUITE, FLAGS, e0, e1, e2, e3]
    }
}
