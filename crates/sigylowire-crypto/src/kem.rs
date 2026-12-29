use std::fmt;

use rand_core::CryptoRng;
use sigylowire_core::AuthenticationFailed;
use sigylowire_mix::{HybridKem, KEM_CIPHERTEXT_LEN, LayerSecret};
use thiserror::Error;
use x_wing::{
    DecapsulationKeyRejectNonContrib, Decapsulator, Encapsulate, EncapsulationKey, KeyExport,
    KeyInit, TryDecapsulate,
};
use zeroize::Zeroizing;

use crate::{PostQuantumSuite, secret_from};

/// The seed from which both halves of a private key expand.
pub const NODE_SEED_LEN: usize = 32;
/// ML-KEM-768 encapsulation key (1,184), then X25519 public key (32).
pub const NODE_PUBLIC_KEY_LEN: usize = 1_216;

/// The X-Wing private key of a node for one epoch.
///
/// Wiped on drop. There is no `Clone`, no way to read it back, and `Debug` shows
/// nothing. It lives on the heap, so that moving it copies nothing. Building it
/// does leave a copy of the seed on the stack: `x-wing` cannot build in place.
pub struct NodePrivateKey(Box<DecapsulationKeyRejectNonContrib>);

impl NodePrivateKey {
    /// The key that this seed always gives.
    #[must_use]
    pub fn from_seed(seed: &Zeroizing<[u8; NODE_SEED_LEN]>) -> Self {
        Self(Box::new(DecapsulationKeyRejectNonContrib::new((&**seed).into())))
    }

    /// A new key, from one fill of 32 bytes.
    #[must_use]
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        let mut seed = Zeroizing::new([0; NODE_SEED_LEN]);
        rng.fill_bytes(seed.as_mut_slice());
        Self::from_seed(&seed)
    }

    /// The key to publish in the epoch document.
    #[must_use]
    pub fn public_key(&self) -> NodePublicKey {
        NodePublicKey(self.0.encapsulation_key().clone())
    }
}

impl fmt::Debug for NodePrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodePrivateKey(<redacted>)")
    }
}

/// The X-Wing public key of a node for one epoch.
#[derive(Clone)]
pub struct NodePublicKey(EncapsulationKey);

/// The bytes are not the public key of any node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("invalid public key")]
pub struct InvalidPublicKey;

impl NodePublicKey {
    /// Reads a published key.
    ///
    /// # Errors
    ///
    /// [`InvalidPublicKey`] if the ML-KEM half is not in its canonical encoding.
    /// The X25519 half is not judged: whoever publishes a weak one gives away
    /// only its own secrets.
    pub fn from_bytes(bytes: &[u8; NODE_PUBLIC_KEY_LEN]) -> Result<Self, InvalidPublicKey> {
        EncapsulationKey::try_from(bytes.as_slice()).map(Self).map_err(|_| InvalidPublicKey)
    }

    /// The key in the form to publish.
    #[must_use]
    pub fn to_bytes(&self) -> Box<[u8; NODE_PUBLIC_KEY_LEN]> {
        Box::new(self.0.to_bytes().into())
    }
}

impl fmt::Debug for NodePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodePublicKey(<redacted>)")
    }
}

impl HybridKem for PostQuantumSuite {
    type PublicKey = NodePublicKey;
    type PrivateKey = NodePrivateKey;

    fn encapsulate(
        &self,
        to: &NodePublicKey,
        rng: &mut impl CryptoRng,
    ) -> (Box<[u8; KEM_CIPHERTEXT_LEN]>, LayerSecret) {
        let (ciphertext, secret) = to.0.encapsulate_with_rng(rng);
        (Box::new(ciphertext.into()), LayerSecret::new(secret_from(secret)))
    }

    fn decapsulate(
        &self,
        key: &NodePrivateKey,
        ciphertext: &[u8; KEM_CIPHERTEXT_LEN],
    ) -> Result<LayerSecret, AuthenticationFailed> {
        let secret = key.0.try_decapsulate(ciphertext.into()).map_err(|_| AuthenticationFailed)?;
        Ok(LayerSecret::new(secret_from(secret)))
    }
}
