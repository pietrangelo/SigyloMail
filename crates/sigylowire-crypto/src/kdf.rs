use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use sigylowire_mix::{KeyDerivation, LayerSecret, Prk, SuiteFailure};
use zeroize::Zeroizing;

use crate::{PostQuantumSuite, secret_from};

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
        let hkdf = Hkdf::<Sha256>::from_prk(prk.as_bytes()).map_err(|_| SuiteFailure)?;
        let mut okm = Zeroizing::new([0; N]);
        hkdf.expand_multi_info(info, okm.as_mut_slice()).map_err(|_| SuiteFailure)?;
        Ok(okm)
    }

    fn digest(&self, bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }
}
