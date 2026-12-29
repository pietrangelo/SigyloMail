use sigylowire_core::PAYLOAD_LEN;
use sigylowire_mix::{PayloadCipher, PayloadKey};

use crate::PostQuantumSuite;

impl PayloadCipher for PostQuantumSuite {
    fn encrypt(&self, _key: &PayloadKey, _payload: &mut [u8; PAYLOAD_LEN]) {} // STUB

    fn decrypt(&self, _key: &PayloadKey, _payload: &mut [u8; PAYLOAD_LEN]) {} // STUB
}
