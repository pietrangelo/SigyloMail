use std::fmt;

use subtle::{ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use thiserror::Error;
use zeroize::Zeroize;

use crate::layout::{BLOCK_LEN, LENGTH_PREFIX_LEN, MAX_CONTENT_LEN};

/// Plaintext of fixed size: `length (u16, big endian) | content | zeros`.
///
/// Lives on the heap so that moving it leaves no copies behind, and is wiped on
/// drop. It has no `Clone` and its `Debug` shows nothing.
pub struct PaddedBlock(Box<[u8; BLOCK_LEN]>);

/// Why padding failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum PaddingError {
    /// The sender's content does not fit; it must be fragmented first.
    #[error("content is {actual} bytes long, the maximum is {MAX_CONTENT_LEN}")]
    ContentTooLong {
        /// Length of the content.
        actual: usize,
    },
    /// The received block is not something [`PaddedBlock::pad`] produces. The
    /// cause is left out on purpose.
    #[error("malformed padding")]
    Malformed,
}

impl PaddedBlock {
    /// An all-zero block, for a cipher to decrypt into.
    #[must_use]
    pub fn zeroed() -> Self {
        Self(Box::new([0; BLOCK_LEN]))
    }

    /// Pads `content` to the block size.
    ///
    /// # Errors
    ///
    /// [`PaddingError::ContentTooLong`] beyond [`MAX_CONTENT_LEN`].
    pub fn pad(content: &[u8]) -> Result<Self, PaddingError> {
        Self::pad_parts(&[], content)
    }

    /// Pads `head | tail` without joining them in a buffer that nobody wipes.
    pub(crate) fn pad_parts(head: &[u8], tail: &[u8]) -> Result<Self, PaddingError> {
        let actual = head.len().saturating_add(tail.len());
        let length = u16::try_from(actual)
            .ok()
            .filter(|_| actual <= MAX_CONTENT_LEN)
            .ok_or(PaddingError::ContentTooLong { actual })?
            .to_be_bytes();
        let mut block = Self::zeroed();
        for (slot, byte) in block.0.iter_mut().zip(length.iter().chain(head).chain(tail)) {
            *slot = *byte;
        }
        Ok(block)
    }

    /// The whole block, padding included.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; BLOCK_LEN] {
        &self.0
    }

    /// The whole block, for a cipher to work in place.
    pub fn as_mut_bytes(&mut self) -> &mut [u8; BLOCK_LEN] {
        &mut self.0
    }

    /// Checks the padding and gives access to the content.
    ///
    /// Reads the whole block whatever its content, so that the time taken does
    /// not depend on the length. Call it only on authenticated data.
    ///
    /// # Errors
    ///
    /// [`PaddingError::Malformed`] for an impossible length or non-zero padding.
    pub fn unpad(self) -> Result<Content, PaddingError> {
        let [high, low, rest @ ..] = &*self.0;
        let length = u16::from_be_bytes([*high, *low]);

        let mut stray = 0;
        // `position` counts from 1: a byte is content while position <= length.
        for (position, byte) in (1_u16..).zip(rest) {
            stray |= u8::conditional_select(&0, byte, position.ct_gt(&length));
        }
        let fits = !u64::from(length).ct_gt(&(MAX_CONTENT_LEN as u64));
        if bool::from(fits & stray.ct_eq(&0)) {
            Ok(Content { block: self, length: length.into() })
        } else {
            Err(PaddingError::Malformed)
        }
    }
}

impl Drop for PaddedBlock {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for PaddedBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PaddedBlock(<redacted>)")
    }
}

/// Content of a block whose padding has been checked.
pub struct Content {
    block: PaddedBlock,
    /// At most `MAX_CONTENT_LEN`: `unpad` is the only constructor.
    length: usize,
}

impl Content {
    /// The content, without length and padding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        let end = LENGTH_PREFIX_LEN.saturating_add(self.length);
        // Always in range by construction; the fallback only avoids a panic path.
        self.block.0.get(LENGTH_PREFIX_LEN..end).unwrap_or_default()
    }
}

impl fmt::Debug for Content {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Content(<redacted>)")
    }
}
