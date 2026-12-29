use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use sigylowire_core::AuthenticationFailed;
use sigylowire_mix::{HEADER_MAC_LEN, HeaderCipher, HeaderKeys};
use zeroize::Zeroizing;

use crate::PostQuantumSuite;

/// Block of SHA-256, to which HMAC pads its key.
const HMAC_KEY_LEN: usize = 64;

impl HeaderCipher for PostQuantumSuite {
    fn seal(&self, keys: &HeaderKeys, ad: &[&[u8]], body: &mut [u8]) -> [u8; HEADER_MAC_LEN] {
        apply_keystream(keys, body);
        authenticate(keys, ad, body).finalize().into_bytes().into()
    }

    fn open(
        &self,
        keys: &HeaderKeys,
        ad: &[&[u8]],
        body: &mut [u8],
        mac: &[u8; HEADER_MAC_LEN],
    ) -> Result<(), AuthenticationFailed> {
        // `verify` compares in constant time.
        authenticate(keys, ad, body).verify(mac.into()).map_err(|_| AuthenticationFailed)?;
        apply_keystream(keys, body);
        Ok(())
    }
}

/// Encrypts or decrypts. The nonce can be fixed because each key serves once.
fn apply_keystream(keys: &HeaderKeys, body: &mut [u8]) {
    ChaCha20::new(keys.enc().into(), &[0; 12].into()).apply_keystream(body);
}

fn authenticate(keys: &HeaderKeys, ad: &[&[u8]], body: &[u8]) -> Hmac<Sha256> {
    // Padded here, because only the constructor for whole blocks cannot fail.
    let mut key = Zeroizing::new([0; HMAC_KEY_LEN]);
    for (slot, byte) in key.iter_mut().zip(keys.mac()) {
        *slot = *byte;
    }
    let mut hmac = <Hmac<Sha256> as KeyInit>::new((&*key).into());
    for part in ad {
        hmac.update(part);
    }
    hmac.chain_update(body)
}
