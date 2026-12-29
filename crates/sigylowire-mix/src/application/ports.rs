use rand_core::CryptoRng;
use sigylowire_core::{AuthenticationFailed, PAYLOAD_LEN};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::core::{
    layer::{HEADER_MAC_LEN, KEM_CIPHERTEXT_LEN},
    secrets::{HeaderKeys, LayerSecret, PayloadKey, Prk},
};

/// Port: the hybrid key encapsulation of every layer, classical and post-quantum
/// at once. There is no fallback to one of the two.
pub trait HybridKem {
    /// Key to which a sender encapsulates.
    type PublicKey;
    /// Key of a node for one epoch. It must wipe itself on drop.
    type PrivateKey;

    /// Shares a new secret with the owner of `to`.
    ///
    /// It takes exactly one fill of 64 bytes from `rng`, so that a frame can be
    /// reproduced from its randomness.
    fn encapsulate(
        &self,
        to: &Self::PublicKey,
        rng: &mut impl CryptoRng,
    ) -> (Box<[u8; KEM_CIPHERTEXT_LEN]>, LayerSecret);

    /// Finds the secret in `ciphertext`.
    ///
    /// Success proves nothing: an altered ciphertext normally yields another
    /// secret. Nothing may change until the layer's MAC has been verified.
    ///
    /// # Errors
    ///
    /// [`AuthenticationFailed`] if the classical half contributes no secret, as
    /// with a low-order X25519 share.
    fn decapsulate(
        &self,
        key: &Self::PrivateKey,
        ciphertext: &[u8; KEM_CIPHERTEXT_LEN],
    ) -> Result<LayerSecret, AuthenticationFailed>;
}

/// Port: HKDF-SHA256 and SHA-256.
pub trait KeyDerivation {
    /// HKDF-Extract.
    fn extract(&self, salt: &[u8], ikm: &LayerSecret) -> Prk;

    /// HKDF-Expand over the concatenation of the parts of `info`. `N` is at most
    /// 192 here, far below the limit of HKDF.
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: never a key that was not derived.
    fn expand<const N: usize>(
        &self,
        prk: &Prk,
        info: &[&[u8]],
    ) -> Result<Zeroizing<[u8; N]>, SuiteFailure>;

    /// SHA-256.
    fn digest(&self, bytes: &[u8]) -> [u8; 32];
}

/// Port: encryption of a header layer, ChaCha20 and then HMAC-SHA256 over
/// `ad | body`. A key pair seals a single body, so the nonce is fixed.
pub trait HeaderCipher {
    /// Encrypts `body` in place. `ad`, whose parts are concatenated, is
    /// authenticated but not encrypted. Returns the whole MAC.
    fn seal(&self, keys: &HeaderKeys, ad: &[&[u8]], body: &mut [u8]) -> [u8; HEADER_MAC_LEN];

    /// Verifies the MAC in constant time, and only then decrypts `body` in place.
    ///
    /// # Errors
    ///
    /// [`AuthenticationFailed`], with `body` left as it was.
    fn open(
        &self,
        keys: &HeaderKeys,
        ad: &[&[u8]],
        body: &mut [u8],
        mac: &[u8; HEADER_MAC_LEN],
    ) -> Result<(), AuthenticationFailed>;
}

/// Port: the wide-block cipher of the payload, LIONESS.
///
/// Changing one bit of its input must make the whole output random. It does not
/// authenticate: the edge looks for the zeros that open the
/// payload of a request, and the client for those of a response.
pub trait PayloadCipher {
    /// Adds one layer, in place.
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: `payload` must not be used.
    fn encrypt(
        &self,
        key: &PayloadKey,
        payload: &mut [u8; PAYLOAD_LEN],
    ) -> Result<(), SuiteFailure>;

    /// Removes one layer, in place.
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: `payload` must not be used.
    fn decrypt(
        &self,
        key: &PayloadKey,
        payload: &mut [u8; PAYLOAD_LEN],
    ) -> Result<(), SuiteFailure>;
}

/// A library refused to work. It does not say which one, nor why.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("cryptographic suite failure")]
pub struct SuiteFailure;

/// Whoever opens a frame treats a failure like any frame that is not authentic.
impl From<SuiteFailure> for AuthenticationFailed {
    fn from(_: SuiteFailure) -> Self {
        Self
    }
}

/// Everything a layer needs. Whatever implements the four ports has it.
pub trait LayerSuite: HybridKem + KeyDerivation + HeaderCipher + PayloadCipher {}

impl<S: HybridKem + KeyDerivation + HeaderCipher + PayloadCipher> LayerSuite for S {}
