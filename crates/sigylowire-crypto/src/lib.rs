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
//! [`ClientSuite`] is the suite `0x01` of RFC 0003 for the end-to-end session, with
//! the invitation of RFC 0001, §7.2, that comes before it:
//!
//! | Port | Construction |
//! |---|---|
//! | [`DiffieHellman`](sigylomail_client::session::DiffieHellman) | X25519 |
//! | [`SessionKem`](sigylomail_client::session::SessionKem) | ML-KEM-1024 |
//! | [`SessionKeySchedule`](sigylomail_client::session::SessionKeySchedule) | HKDF-SHA256, SHA-256 |
//! | [`MessageCipher`](sigylomail_client::session::MessageCipher) | ChaCha20, then HMAC-SHA256 |
//! | [`InvitationSchedule`](sigylomail_client::invitation::InvitationSchedule) | HKDF-SHA256, SHA-256 |
//!
//! This crate has no independent audit. Of the cryptographic libraries underneath,
//! only `chacha20` is known to have one, of an earlier version.
#![forbid(unsafe_code)]

mod header;
mod invitation;
mod kdf;
mod kem;
mod payload;
mod session;

use blake2::digest::{
    array::Array,
    consts::{U32, U64},
};
use hmac::{Hmac, KeyInit};
use sha2::Sha256;
use zeroize::Zeroizing;

// Only their features matter: see the manifest.
use sha3 as _;
use shake as _;

pub use kem::{
    InvalidPublicKey, NODE_PUBLIC_KEY_LEN, NODE_SEED_LEN, NodePrivateKey, NodePublicKey,
};

pub use session::ClientSuite;

/// The only suite of this version for the mixnet, hybrid and post-quantum. There is no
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

/// Block of SHA-256, to which HMAC pads its key.
const HMAC_KEY_LEN: usize = 64;

/// HMAC-SHA256 with this key. It is padded here, because only the constructor for
/// whole blocks cannot fail.
fn hmac_with(key: &[u8; 32]) -> Hmac<Sha256> {
    let mut block = Zeroizing::new([0; HMAC_KEY_LEN]);
    for (slot, byte) in block.iter_mut().zip(key) {
        *slot = *byte;
    }
    <Hmac<Sha256> as KeyInit>::new((&*block).into())
}

/// The two keys that one expansion of 64 bytes gives.
fn halves(pair: &[u8; 64]) -> (&[u8; 32], &[u8; 32]) {
    let pair: &Array<u8, U64> = pair.into();
    let (first, second) = pair.split_ref::<U32>();
    (first.as_ref(), second.as_ref())
}
