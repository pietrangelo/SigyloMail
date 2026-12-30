//! X25519 and ML-KEM-1024.

use ml_kem::{
    DecapsulationKey, EncapsulationKey, MlKem1024,
    kem::{Decapsulate, Encapsulate, KeyExport},
};
use rand_core::CryptoRng;
use sigylomail_client::session::{
    DhPublic, DhSecret, DhShared, DiffieHellman, InvalidKemPublic, KEM_SEED_LEN, KemCiphertext,
    KemPublic, KemSeed, KemShared, NonContributory, SessionKem,
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::ClientSuite;
use crate::secret_from;

impl DiffieHellman for ClientSuite {
    fn generate_dh(&self, rng: &mut impl CryptoRng) -> (DhSecret, DhPublic) {
        let mut bytes = Zeroizing::new([0; 32]);
        rng.fill_bytes(bytes.as_mut_slice());
        let public = PublicKey::from(&StaticSecret::from(*bytes));
        (DhSecret::new(bytes), DhPublic::new(public.to_bytes()))
    }

    fn agree(&self, ours: &DhSecret, theirs: &DhPublic) -> Result<DhShared, NonContributory> {
        let ours = StaticSecret::from(*ours.as_bytes());
        let shared = ours.diffie_hellman(&PublicKey::from(*theirs.as_bytes()));
        if !shared.was_contributory() {
            return Err(NonContributory);
        }
        Ok(DhShared::new(Zeroizing::new(*shared.as_bytes())))
    }
}

impl SessionKem for ClientSuite {
    fn generate_kem(&self, rng: &mut impl CryptoRng) -> (KemSeed, KemPublic) {
        let mut bytes = Zeroizing::new([0; KEM_SEED_LEN]);
        rng.fill_bytes(bytes.as_mut_slice());
        let public = private_key(&bytes).encapsulation_key().to_bytes();
        (KemSeed::new(bytes), KemPublic::new(public.into()))
    }

    fn check(&self, key: &KemPublic) -> Result<(), InvalidKemPublic> {
        public_key(key).map(drop)
    }

    fn encapsulate(
        &self,
        to: &KemPublic,
        rng: &mut impl CryptoRng,
    ) -> Result<(KemCiphertext, KemShared), InvalidKemPublic> {
        let (ciphertext, shared) = public_key(to)?.encapsulate_with_rng(rng);
        Ok((KemCiphertext::new(ciphertext.into()), KemShared::new(secret_from(shared))))
    }

    fn decapsulate(&self, seed: &KemSeed, ciphertext: &KemCiphertext) -> KemShared {
        let shared = private_key(seed.as_bytes()).decapsulate(ciphertext.as_bytes().into());
        KemShared::new(secret_from(shared))
    }
}

/// The modulus check of FIPS 203 is in this constructor: there is no other way to
/// a key that encapsulates (SW-110, SW-123).
fn public_key(key: &KemPublic) -> Result<EncapsulationKey<MlKem1024>, InvalidKemPublic> {
    EncapsulationKey::new(key.as_bytes().into()).map_err(|_| InvalidKemPublic)
}

/// Expanded at every use, because only the seed is saved.
fn private_key(seed: &[u8; KEM_SEED_LEN]) -> DecapsulationKey<MlKem1024> {
    DecapsulationKey::from_seed((*seed).into())
}
