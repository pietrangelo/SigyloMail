//! Use cases and the ports they need.

pub mod contact;
pub mod invitation;
pub mod session;

use rand_core::CryptoRng;
use zeroize::Zeroizing;

/// 32 random bytes, with exactly one fill.
fn draw(rng: &mut impl CryptoRng) -> Zeroizing<[u8; 32]> {
    let mut bytes = Zeroizing::new([0; 32]);
    rng.fill_bytes(bytes.as_mut_slice());
    bytes
}
