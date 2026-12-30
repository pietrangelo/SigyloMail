use super::{
    codec::{Reader, join},
    layout::{BLOCK_LEN, PREFIX},
    outcome::MalformedBlock,
    values::{AuthHash, DhPublic, KemPublic},
};

/// The inviter's public block: 1636 bytes, one encoding (RFC 0003, §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicBlock {
    identity: DhPublic,
    prekey: DhPublic,
    kem: KemPublic,
}

impl PublicBlock {
    /// A block with `IK_A`, `PK_A` and `ek_A`.
    #[must_use]
    pub fn new(identity: DhPublic, prekey: DhPublic, kem: KemPublic) -> Self {
        Self { identity, prekey, kem }
    }

    /// Reads a block. The modulus check of `ek_A` needs a port:
    /// [`Session::reply`](crate::session::Session::reply) does it.
    ///
    /// # Errors
    ///
    /// [`MalformedBlock`] if length, version, suite or zero bytes are wrong (SW-110).
    pub fn parse(bytes: &[u8]) -> Result<Self, MalformedBlock> {
        Self::read(bytes).ok_or(MalformedBlock)
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        if *reader.take()? != PREFIX {
            return None;
        }
        let block = Self {
            identity: DhPublic::new(*reader.take()?),
            prekey: DhPublic::new(*reader.take()?),
            kem: KemPublic::new(*reader.take()?),
        };
        reader.finish()?;
        Some(block)
    }

    /// The bytes to publish.
    #[must_use]
    pub fn encode(&self) -> Box<[u8; BLOCK_LEN]> {
        join(&[&PREFIX, self.identity.as_bytes(), self.prekey.as_bytes(), self.kem.as_bytes()])
    }

    /// `IK_A`.
    #[must_use]
    pub fn identity(&self) -> &DhPublic {
        &self.identity
    }

    /// `PK_A`.
    #[must_use]
    pub fn prekey(&self) -> &DhPublic {
        &self.prekey
    }

    /// `ek_A`, not yet checked.
    #[must_use]
    pub fn kem(&self) -> &KemPublic {
        &self.kem
    }
}

/// A block covered by an `auth_hash` that matched.
/// [`Session::reply`](crate::session::Session::reply) accepts nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBlock {
    pub(crate) block: PublicBlock,
    pub(crate) auth: AuthHash,
}

impl VerifiedBlock {
    /// Called only by the invitation module, after the checks of SW-130, and by tests.
    #[must_use]
    pub fn assume_verified(block: PublicBlock, auth: AuthHash) -> Self {
        Self { block, auth }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn block() -> PublicBlock {
        PublicBlock::new(
            DhPublic::new([0xa1; 32]),
            DhPublic::new([0xa2; 32]),
            KemPublic::new([0xa3; 1_568]),
        )
    }

    /// The table of RFC 0003, §3.
    fn by_the_table() -> Vec<u8> {
        [&[1, 1, 0, 0][..], &[0xa1; 32], &[0xa2; 32], &[0xa3; 1_568]].concat()
    }

    #[test]
    fn a_block_has_the_fields_of_the_table_in_order() {
        assert_eq!(block().encode()[..], by_the_table());
    }

    #[test]
    fn a_block_survives_a_round_trip() {
        let read = PublicBlock::parse(&by_the_table()).unwrap();
        assert_eq!(read, block());
        assert_eq!(read.identity(), &DhPublic::new([0xa1; 32]));
        assert_eq!(read.prekey(), &DhPublic::new([0xa2; 32]));
        assert_eq!(read.kem(), &KemPublic::new([0xa3; 1_568]));
        assert_eq!(read.encode()[..], by_the_table());
    }

    mod adversary {
        use super::*;

        /// SW-110.
        #[test]
        fn every_bit_of_version_suite_and_zero_bytes_matters() {
            for bit in 0..32 {
                let mut changed = by_the_table();
                changed[bit / 8] ^= 1 << (bit % 8);
                assert_eq!(PublicBlock::parse(&changed), Err(MalformedBlock), "bit {bit}");
            }
        }

        /// SW-110.
        #[test]
        fn every_length_but_the_exact_one_is_refused() {
            let long = [by_the_table(), by_the_table()].concat();
            for len in (0..=long.len()).filter(|len| *len != 1_636) {
                assert_eq!(PublicBlock::parse(&long[..len]), Err(MalformedBlock), "{len} bytes");
            }
        }
    }
}
