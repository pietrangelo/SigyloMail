use blake2::{Blake2bMac, digest::consts::U32};
use chacha20::{ChaCha20, cipher::KeyInit};
use lioness_rs::Lioness;
use sigylowire_core::PAYLOAD_LEN;
use sigylowire_mix::{PayloadCipher, PayloadKey, SuiteFailure};

use crate::PostQuantumSuite;

type WideBlockCipher = Lioness<ChaCha20, Blake2bMac<U32>>;

impl PayloadCipher for PostQuantumSuite {
    fn encrypt(
        &self,
        key: &PayloadKey,
        payload: &mut [u8; PAYLOAD_LEN],
    ) -> Result<(), SuiteFailure> {
        WideBlockCipher::new(key.as_bytes().into()).encrypt_block(payload).map_err(|_| SuiteFailure)
    }

    fn decrypt(
        &self,
        key: &PayloadKey,
        payload: &mut [u8; PAYLOAD_LEN],
    ) -> Result<(), SuiteFailure> {
        WideBlockCipher::new(key.as_bytes().into()).decrypt_block(payload).map_err(|_| SuiteFailure)
    }
}
