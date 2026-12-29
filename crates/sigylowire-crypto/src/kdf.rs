use sigylowire_mix::{KeyDerivation, LayerSecret, Prk};
use zeroize::Zeroizing;

use crate::PostQuantumSuite;

impl KeyDerivation for PostQuantumSuite {
    fn extract(&self, _salt: &[u8], _ikm: &LayerSecret) -> Prk {
        Prk::new(Zeroizing::new([0; 32])) // STUB
    }

    fn expand<const N: usize>(&self, _prk: &Prk, _info: &[&[u8]]) -> Zeroizing<[u8; N]> {
        Zeroizing::new([0; N]) // STUB
    }

    fn digest(&self, _bytes: &[u8]) -> [u8; 32] {
        [0; 32] // STUB
    }
}
