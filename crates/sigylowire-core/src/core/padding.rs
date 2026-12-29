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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::core::BLOB_PLAINTEXT_LEN;

    type Blob = Plaintext<BLOB_PLAINTEXT_LEN>;
    const MAX_CONTENT_LEN: usize = BLOB_PLAINTEXT_LEN - 2;

    fn block_of(bytes: &[u8; BLOB_PLAINTEXT_LEN]) -> Blob {
        let mut block = Blob::zeroed();
        *block.as_mut_bytes() = *bytes;
        block
    }

    #[test]
    fn every_admissible_length_round_trips() {
        let content = [0xff; MAX_CONTENT_LEN];
        for len in 0..=MAX_CONTENT_LEN {
            let block = Blob::pad(&content[..len]).unwrap();
            assert!(*block.unpad().unwrap().as_bytes() == content[..len]);
        }
    }

    #[test]
    fn content_beyond_the_maximum_is_refused_not_truncated() {
        let actual = MAX_CONTENT_LEN + 1;
        assert_eq!(
            Blob::pad(&vec![0; actual]).unwrap_err(),
            PaddingError::ContentTooLong { actual, max: MAX_CONTENT_LEN }
        );
    }

    #[test]
    fn the_smallest_and_the_largest_block_work_too() {
        assert_eq!(Plaintext::<3>::pad(b"a").unwrap().unpad().unwrap().as_bytes(), b"a");
        let content = [1; 0xffff - 2];
        let block = Plaintext::<0xffff>::pad(&content).unwrap();
        assert!(*block.unpad().unwrap().as_bytes() == content);
    }

    mod adversary {
        use super::*;

        #[test]
        fn a_declared_length_beyond_the_block_is_malformed() {
            for declared in [MAX_CONTENT_LEN + 1, BLOB_PLAINTEXT_LEN, usize::from(u16::MAX)] {
                let mut bytes = [0; BLOB_PLAINTEXT_LEN];
                bytes[..2].copy_from_slice(&u16::try_from(declared).unwrap().to_be_bytes());
                assert_eq!(block_of(&bytes).unpad().unwrap_err(), PaddingError::Malformed);
            }
        }

        #[test]
        fn any_non_zero_padding_byte_is_malformed() {
            let valid = *Blob::pad(b"abc").unwrap().as_bytes();
            for offset in 5..BLOB_PLAINTEXT_LEN {
                let mut bytes = valid;
                bytes[offset] = 0x80;
                assert_eq!(block_of(&bytes).unpad().unwrap_err(), PaddingError::Malformed);
            }
        }

        #[test]
        fn debug_output_never_shows_plaintext() {
            let block = Blob::pad(&[0xab; 4]).unwrap();
            assert_eq!(format!("{block:?}"), "Plaintext(<redacted>)");
            assert_eq!(format!("{:?}", block.unpad().unwrap()), "Content(<redacted>)");
        }
    }
}
