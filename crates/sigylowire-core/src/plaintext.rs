use std::fmt;

use zeroize::Zeroizing;

/// Decrypted bytes of fixed size.
///
/// They live on the heap, so that moving them leaves no copies behind, and are
/// wiped on drop. There is no `Clone`, and `Debug` shows nothing.
pub struct Plaintext<const N: usize>(Box<Zeroizing<[u8; N]>>);

impl<const N: usize> Plaintext<N> {
    /// All zeros, for a cipher to decrypt into.
    #[must_use]
    pub fn zeroed() -> Self {
        Self(Box::new(Zeroizing::new([0; N])))
    }

    /// Joins `parts`, then zeros up to `N`. Bytes beyond `N` are ignored:
    /// callers check the length first.
    pub(crate) fn from_parts(parts: &[&[u8]]) -> Self {
        let mut plaintext = Self::zeroed();
        for (slot, byte) in plaintext.0.iter_mut().zip(parts.iter().copied().flatten()) {
            *slot = *byte;
        }
        plaintext
    }

    /// The bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    /// The bytes, for a cipher to work in place.
    pub fn as_mut_bytes(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> fmt::Debug for Plaintext<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Plaintext(<redacted>)")
    }
}
