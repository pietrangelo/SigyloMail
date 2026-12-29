use std::fmt;

use rand_core::CryptoRng;
use sigylowire_core::AuthenticationFailed;
use sigylowire_mix::{HybridKem, KEM_CIPHERTEXT_LEN, LAYER_SECRET_LEN, LayerSecret};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::PostQuantumSuite;

/// The seed from which both halves of a private key expand.
pub const NODE_SEED_LEN: usize = 32;
/// ML-KEM-768 encapsulation key (1,184), then X25519 public key (32).
pub const NODE_PUBLIC_KEY_LEN: usize = 1_216;

/// The X-Wing private key of a node for one epoch.
///
/// Wiped on drop. There is no `Clone`, no way to read it back, and `Debug` shows
/// nothing.
pub struct NodePrivateKey(()); // STUB

impl NodePrivateKey {
    /// The key that this seed always gives.
    #[must_use]
    pub fn from_seed(_seed: &Zeroizing<[u8; NODE_SEED_LEN]>) -> Self {
        Self(()) // STUB
    }

    /// A new key, from one fill of 32 bytes.
    #[must_use]
    pub fn generate(_rng: &mut impl CryptoRng) -> Self {
        Self(()) // STUB
    }

    /// The key to publish in the epoch document.
    #[must_use]
    pub fn public_key(&self) -> NodePublicKey {
        NodePublicKey(()) // STUB
    }
}

impl fmt::Debug for NodePrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodePrivateKey(<redacted>)")
    }
}

/// The X-Wing public key of a node for one epoch.
#[derive(Clone)]
pub struct NodePublicKey(()); // STUB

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
    pub fn from_bytes(_bytes: &[u8; NODE_PUBLIC_KEY_LEN]) -> Result<Self, InvalidPublicKey> {
        Err(InvalidPublicKey) // STUB
    }

    /// The key in the form to publish.
    #[must_use]
    pub fn to_bytes(&self) -> Box<[u8; NODE_PUBLIC_KEY_LEN]> {
        Box::new([0; NODE_PUBLIC_KEY_LEN]) // STUB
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
        _to: &NodePublicKey,
        _rng: &mut impl CryptoRng,
    ) -> (Box<[u8; KEM_CIPHERTEXT_LEN]>, LayerSecret) {
        // STUB
        (Box::new([0; KEM_CIPHERTEXT_LEN]), LayerSecret::new(Zeroizing::new([0; LAYER_SECRET_LEN])))
    }

    fn decapsulate(
        &self,
        _key: &NodePrivateKey,
        _ciphertext: &[u8; KEM_CIPHERTEXT_LEN],
    ) -> Result<LayerSecret, AuthenticationFailed> {
        Err(AuthenticationFailed) // STUB
    }
}
