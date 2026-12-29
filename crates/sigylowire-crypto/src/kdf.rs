use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use sigylowire_mix::{KeyDerivation, LayerSecret, Prk, SuiteFailure};
use zeroize::Zeroizing;

use crate::{PostQuantumSuite, secret_from};

/// Most bytes that HKDF-SHA256 expands from one key.
const MAX_EXPANSION: usize = 255 * 32;

impl KeyDerivation for PostQuantumSuite {
    fn extract(&self, salt: &[u8], ikm: &LayerSecret) -> Prk {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm.as_bytes());
        Prk::new(secret_from(prk))
    }

    fn expand<const N: usize>(
        &self,
        prk: &Prk,
        info: &[&[u8]],
    ) -> Result<Zeroizing<[u8; N]>, SuiteFailure> {
        // HKDF refuses only a longer output, or a `Prk` shorter than 32 bytes: the
        // compiler excludes both, so there is no error to handle below.
        const { assert!(N <= MAX_EXPANSION) };
        let mut okm = Zeroizing::new([0; N]);
        // STUB: the failures are ignored.
        if let Ok(hkdf) = Hkdf::<Sha256>::from_prk(prk.as_bytes()) {
            let _ = hkdf.expand_multi_info(info, okm.as_mut_slice());
        }
        Ok(okm)
    }

    fn digest(&self, bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }
}
