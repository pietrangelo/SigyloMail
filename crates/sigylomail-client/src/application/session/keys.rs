use rand_core::CryptoRng;
use sigylowire_core::SlotDay;

use super::ports::{DiffieHellman, SessionKem};
use crate::core::session::{
    block::PublicBlock,
    codec::{Kind, Reader, save},
    layout::BLOCK_LEN,
    outcome::CorruptRecord,
    record::Record,
    values::{DhPublic, DhSecret, KemSeed},
};

/// Stage one of the replier: `IK_B` and `EK_B`, before the block. In person they
/// are saved before the reply card is shown (SW-140).
pub struct ReplierKeys {
    pub(super) identity: (DhSecret, DhPublic),
    pub(super) ephemeral: (DhSecret, DhPublic),
}

impl ReplierKeys {
    /// Draws `IK_B`, then `EK_B`.
    pub fn generate(suite: &impl DiffieHellman, rng: &mut impl CryptoRng) -> Self {
        let identity = suite.generate_dh(rng);
        let ephemeral = suite.generate_dh(rng);
        Self { identity, ephemeral }
    }

    /// `IK_B`.
    #[must_use]
    pub fn identity(&self) -> &DhPublic {
        &self.identity.1
    }

    /// `EK_B`.
    #[must_use]
    pub fn ephemeral(&self) -> &DhPublic {
        &self.ephemeral.1
    }

    /// The form to save.
    #[must_use]
    pub fn export(&self) -> Record {
        save(Kind::Replier, |sink| {
            for (secret, public) in [&self.identity, &self.ephemeral] {
                sink.put(secret.as_bytes());
                sink.put(public.as_bytes());
            }
        })
    }

    /// Reads the saved form. That each public key belongs to its private half is
    /// not checked: it would take the cryptography.
    ///
    /// # Errors
    ///
    /// [`CorruptRecord`] if this version did not write it.
    pub fn import(record: &Record) -> Result<Self, CorruptRecord> {
        Self::read(record).ok_or(CorruptRecord)
    }

    fn read(record: &Record) -> Option<Self> {
        let mut reader = Reader::of_record(record, Kind::Replier)?;
        let mut pair = || Some((DhSecret::new(reader.secret()?), DhPublic::new(*reader.take()?)));
        let keys = Self { identity: pair()?, ephemeral: pair()? };
        reader.finish()?;
        Some(keys)
    }
}

/// The three key pairs of the inviter's block, with the day they were made.
pub struct InvitationKeys {
    pub(super) identity: DhSecret,
    pub(super) prekey: DhSecret,
    pub(super) seed: KemSeed,
    pub(super) made: SlotDay,
    pub(super) block: PublicBlock,
}

impl InvitationKeys {
    /// Draws `IK_A`, `PK_A`, then the ML-KEM seed.
    pub fn generate<S: DiffieHellman + SessionKem>(
        suite: &S,
        today: SlotDay,
        rng: &mut impl CryptoRng,
    ) -> Self {
        let (identity, identity_public) = suite.generate_dh(rng);
        let (prekey, prekey_public) = suite.generate_dh(rng);
        let (seed, kem) = suite.generate_kem(rng);
        let block = PublicBlock::new(identity_public, prekey_public, kem);
        Self { identity, prekey, seed, made: today, block }
    }

    /// The block to publish.
    #[must_use]
    pub fn block(&self) -> &PublicBlock {
        &self.block
    }

    /// The form to save.
    #[must_use]
    pub fn export(&self) -> Record {
        let block = self.block.encode();
        save(Kind::Invitation, |sink| {
            sink.day(self.made);
            sink.put(self.identity.as_bytes());
            sink.put(self.prekey.as_bytes());
            sink.put(self.seed.as_bytes());
            sink.put(block.as_slice());
        })
    }

    /// Reads the saved form. That the block belongs to the private keys is not
    /// checked: it would take the cryptography.
    ///
    /// # Errors
    ///
    /// [`CorruptRecord`] if this version did not write it.
    pub fn import(record: &Record) -> Result<Self, CorruptRecord> {
        Self::read(record).ok_or(CorruptRecord)
    }

    fn read(record: &Record) -> Option<Self> {
        let mut reader = Reader::of_record(record, Kind::Invitation)?;
        let made = SlotDay::new(reader.number()?);
        let identity = DhSecret::new(reader.secret()?);
        let prekey = DhSecret::new(reader.secret()?);
        let seed = KemSeed::new(reader.secret()?);
        let block = PublicBlock::parse(reader.take::<BLOCK_LEN>()?).ok()?;
        reader.finish()?;
        Some(Self { identity, prekey, seed, made, block })
    }
}
