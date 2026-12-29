use std::fmt;

use subtle::{ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use thiserror::Error;

use super::{layout::LENGTH_PREFIX_LEN, plaintext::Plaintext};

/// Why padding failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum PaddingError {
    /// The sender's content does not fit; it must be fragmented first.
    #[error("content is {actual} bytes long, the maximum is {max}")]
    ContentTooLong {
        /// Length of the content.
        actual: usize,
        /// Longest content the block takes.
        max: usize,
    },
    /// The received block is not something [`Plaintext::pad`] produces. The
    /// cause is left out on purpose.
    #[error("malformed padding")]
    Malformed,
}

/// Padded form: `length (u16, big endian) | content | zeros`.
impl<const N: usize> Plaintext<N> {
    /// Longest content that fits. Does not compile for an `N` that the length
    /// field cannot describe.
    pub const MAX_CONTENT_LEN: usize = {
        assert!(N > LENGTH_PREFIX_LEN && N <= 0xffff);
        N - LENGTH_PREFIX_LEN
    };

    /// Pads `content` to `N` bytes.
    ///
    /// # Errors
    ///
    /// [`PaddingError::ContentTooLong`] beyond [`Self::MAX_CONTENT_LEN`].
    pub fn pad(content: &[u8]) -> Result<Self, PaddingError> {
        let (actual, max) = (content.len(), Self::MAX_CONTENT_LEN);
        let length = u16::try_from(actual)
            .ok()
            .filter(|_| actual <= max)
            .ok_or(PaddingError::ContentTooLong { actual, max })?;
        Ok(Self::from_parts(&[&length.to_be_bytes(), content]))
    }

    /// Checks the padding and gives access to the content.
    ///
    /// Reads the whole block whatever its content, so that the time taken does
    /// not depend on the length. Call it only on authenticated data.
    ///
    /// # Errors
    ///
    /// [`PaddingError::Malformed`] for an impossible length or non-zero padding.
    pub fn unpad(self) -> Result<Content<N>, PaddingError> {
        let max = Self::MAX_CONTENT_LEN as u64;
        let mut bytes = self.as_bytes().iter();
        let mut next = || bytes.next().copied().unwrap_or_default();
        let length = u16::from_be_bytes([next(), next()]);

        let mut stray = 0;
        // `position` counts from 1: a byte is content while position <= length.
        for (position, byte) in (1_u16..).zip(bytes) {
            stray |= u8::conditional_select(&0, byte, position.ct_gt(&length));
        }
        let fits = !u64::from(length).ct_gt(&max);
        if bool::from(fits & stray.ct_eq(&0)) {
            Ok(Content { block: self, length: length.into() })
        } else {
            Err(PaddingError::Malformed)
        }
    }
}

/// Content of a block whose padding has been checked.
pub struct Content<const N: usize> {
    block: Plaintext<N>,
    /// At most `N - 2`: `unpad` is the only constructor.
    length: usize,
}

impl<const N: usize> Content<N> {
    /// The content, without length and padding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        let end = LENGTH_PREFIX_LEN.saturating_add(self.length);
        // Always in range by construction; the fallback only avoids a panic path.
        self.block.as_bytes().get(LENGTH_PREFIX_LEN..end).unwrap_or_default()
    }
}

impl<const N: usize> fmt::Debug for Content<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Content(<redacted>)")
    }
}
