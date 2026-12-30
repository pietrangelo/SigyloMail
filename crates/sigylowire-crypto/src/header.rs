use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use sigylowire_core::AuthenticationFailed;
use sigylowire_mix::{HEADER_MAC_LEN, HeaderCipher, HeaderKeys};

use crate::{PostQuantumSuite, hmac_with};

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
    let mut hmac = hmac_with(keys.mac());
    for part in ad {
        hmac.update(part);
    }
    hmac.chain_update(body)
}
