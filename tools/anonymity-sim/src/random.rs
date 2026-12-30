//! Seeded draws. Every generator comes from the seed of the run and a purpose, so
//! that no part of the model shifts the draws of another.

use rand::{Rng, RngExt, SeedableRng, rngs::ChaCha8Rng};

/// A bijection of 64 bits that looks random (the finalizer of SplitMix64).
pub fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// A number for `purpose` and `index`, unrelated to those of any other pair.
pub fn derive(seed: u64, purpose: u64, index: u64) -> u64 {
    let step = 0x9e37_79b9_7f4a_7c15_u64;
    let purpose = mix(seed.wrapping_add(step.wrapping_mul(purpose + 1)));
    mix(purpose.wrapping_add(step.wrapping_mul(index + 1)))
}

/// The generator for `purpose` and `index`.
pub fn stream(seed: u64, purpose: u64, index: u64) -> ChaCha8Rng {
    ChaCha8Rng::seed_from_u64(derive(seed, purpose, index))
}

/// A uniform number in `(0, 1]`.
pub fn unit<R: Rng + ?Sized>(rng: &mut R) -> f64 {
    1.0 - rng.random::<f64>()
}

/// An exponential of the given mean.
pub fn exponential<R: Rng + ?Sized>(rng: &mut R, mean: f64) -> f64 {
    -unit(rng).ln() * mean
}

/// A Poisson count of a small mean.
pub fn poisson<R: Rng + ?Sized>(rng: &mut R, mean: f64) -> usize {
    let floor = (-mean).exp();
    let mut count = 0;
    let mut product = unit(rng);
    while product > floor {
        product *= unit(rng);
        count += 1;
    }
    count
}
