use blake2::{Blake2bMac, digest::consts::U32};
use chacha20::{ChaCha20, cipher::KeyInit};
use lioness_rs::Lioness;
use sigylowire_core::PAYLOAD_LEN;
use sigylowire_mix::{PayloadCipher, PayloadKey};

use crate::PostQuantumSuite;

type WideBlockCipher = Lioness<ChaCha20, Blake2bMac<U32>>;

// The only blocks that LIONESS refuses are those without a right half. With this
// checked, there is no error to handle below.
const _: () = assert!(PAYLOAD_LEN > 32);

impl PayloadCipher for PostQuantumSuite {
    fn encrypt(&self, key: &PayloadKey, payload: &mut [u8; PAYLOAD_LEN]) {
        let _ = WideBlockCipher::new(key.as_bytes().into()).encrypt_block(payload);
    }

    fn decrypt(&self, key: &PayloadKey, payload: &mut [u8; PAYLOAD_LEN]) {
        let _ = WideBlockCipher::new(key.as_bytes().into()).decrypt_block(payload);
    }
}
