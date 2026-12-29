//! Adapters: the cryptographic ports of the SigyloWire domains, implemented with
//! existing libraries. No primitive is written here.
//!
//! [`PostQuantumSuite`] is the whole suite `0x01` of RFC 0001 for the layers of
//! the mixnet:
//!
//! | Port | Construction |
//! |---|---|
//! | [`HybridKem`](sigylowire_mix::HybridKem) | X-Wing, draft 11: X25519 with ML-KEM-768 |
//! | [`KeyDerivation`](sigylowire_mix::KeyDerivation) | HKDF-SHA256, SHA-256 |
//! | [`HeaderCipher`](sigylowire_mix::HeaderCipher) | ChaCha20, then HMAC-SHA256 |
//! | [`PayloadCipher`](sigylowire_mix::PayloadCipher) | LIONESS over ChaCha20 and keyed BLAKE2b-256 |
//!
//! This crate has no independent audit. Of the cryptographic libraries underneath,
//! only `chacha20` is known to have one, of an earlier version.
#![forbid(unsafe_code)]

mod header;
mod kdf;
mod kem;
mod payload;

use blake2::digest::{array::Array, consts::U32};
use zeroize::Zeroizing;

// Only their features matter: see the manifest.
use sha3 as _;
use shake as _;

pub use kem::{
    InvalidPublicKey, NODE_PUBLIC_KEY_LEN, NODE_SEED_LEN, NodePrivateKey, NodePublicKey,
};

/// The only suite of this version, hybrid and post-quantum. There is no
/// negotiation and no fallback to a part of it.
#[derive(Clone, Copy, Debug, Default)]
pub struct PostQuantumSuite;

/// Copies a secret out of a library's array and wipes that array, which does not
/// wipe itself. Copies that the library or the compiler made are out of reach.
fn secret_from(output: Array<u8, U32>) -> Zeroizing<[u8; 32]> {
    let output = Zeroizing::new(output);
    let mut secret = Zeroizing::new([0; 32]);
    secret.copy_from_slice(&output);
    secret
}
