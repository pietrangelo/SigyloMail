//! X-Wing behind the `HybridKem` port.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

mod support;

use sigylowire_core::AuthenticationFailed;
use sigylowire_crypto::{InvalidPublicKey, NodePrivateKey, NodePublicKey, PostQuantumSuite};
use sigylowire_mix::{HopPosition, HybridKem, KEM_CIPHERTEXT_LEN};
use support::{Script, Vectors, X25519_AT, private_key, rng, seed, unhex};
use zeroize::Zeroizing;

fn official() -> Vectors {
    Vectors::parse(include_str!("vectors/xwing_draft11.txt"))
}

/// SW-100.
#[test]
fn encapsulation_reproduces_the_official_vectors_of_draft_11() {
    let vectors = official();
    for i in 1..=3 {
        let to = NodePublicKey::from_bytes(&vectors.array(&format!("{i}.pk"))).unwrap();
        let mut script = Script(vectors.bytes(&format!("{i}.eseed")).to_vec());
        let (ciphertext, secret) = PostQuantumSuite.encapsulate(&to, &mut script);
        assert!(ciphertext[..] == *vectors.bytes(&format!("{i}.ct")));
        assert_eq!(secret.as_bytes()[..], *vectors.bytes(&format!("{i}.ss")));
        assert_eq!(script.0, []);
    }
}

/// SW-100.
#[test]
fn decapsulation_reproduces_the_official_vectors_of_draft_11() {
    let vectors = official();
    for i in 1..=3 {
        let key = NodePrivateKey::from_seed(&Zeroizing::new(vectors.array(&format!("{i}.seed"))));
        assert!(key.public_key().to_bytes()[..] == *vectors.bytes(&format!("{i}.pk")));
        let secret = PostQuantumSuite.decapsulate(&key, &vectors.array(&format!("{i}.ct")));
        assert_eq!(secret.unwrap().as_bytes()[..], *vectors.bytes(&format!("{i}.ss")));
    }
}

#[test]
fn a_public_key_survives_a_round_trip() {
    let bytes = official().array("1.pk");
    assert!(*NodePublicKey::from_bytes(&bytes).unwrap().to_bytes() == bytes);
}

/// X25519 ignores the highest bit of its share, but the combiner of X-Wing hashes
/// the key as published: a node and its senders must keep it as it is.
#[test]
fn a_public_key_keeps_the_bit_that_x25519_ignores() {
    let mut bytes = official().array::<1_216>("1.pk");
    let low = bytes[1_215] & 0x7f;
    for last in [low, low | 0x80] {
        bytes[1_215] = last;
        assert!(*NodePublicKey::from_bytes(&bytes).unwrap().to_bytes() == bytes);
    }
}

#[test]
fn a_generated_key_is_the_one_of_its_32_random_bytes() {
    let mut script = Script(seed(HopPosition::First).to_vec());
    let generated = NodePrivateKey::generate(&mut script);
    assert_eq!(script.0, []);
    let expected = private_key(HopPosition::First).public_key().to_bytes();
    assert!(generated.public_key().to_bytes() == expected);
    let other = private_key(HopPosition::Second).public_key().to_bytes();
    assert!(expected != other);
}

/// Trappola R03. The seed is recognisable, so a leak in any base would show.
#[test]
fn debug_output_never_shows_a_key() {
    let key = private_key(HopPosition::First);
    assert_eq!(format!("{key:?}"), "NodePrivateKey(<redacted>)");
    assert_eq!(format!("{:?}", key.public_key()), "NodePublicKey(<redacted>)");
}

mod adversary {
    use super::*;

    fn genuine() -> (NodePrivateKey, Box<[u8; KEM_CIPHERTEXT_LEN]>, [u8; 32]) {
        let key = private_key(HopPosition::First);
        let (ciphertext, sent) = PostQuantumSuite.encapsulate(&key.public_key(), &mut rng());
        let received = PostQuantumSuite.decapsulate(&key, &ciphertext).unwrap();
        assert_eq!(received.as_bytes(), sent.as_bytes());
        (key, ciphertext, *sent.as_bytes())
    }

    /// Trappole D10 and D13. Either half alone changes the secret, and the KEM
    /// does not complain.
    #[test]
    fn changing_only_one_half_of_the_ciphertext_changes_the_secret() {
        let (key, ciphertext, secret) = genuine();
        for at in (0..KEM_CIPHERTEXT_LEN).step_by(31).chain(X25519_AT..KEM_CIPHERTEXT_LEN) {
            let mut changed = ciphertext.clone();
            changed[at] ^= 1;
            let other = PostQuantumSuite.decapsulate(&key, &changed).unwrap();
            assert_ne!(*other.as_bytes(), secret, "byte {at}");
        }
    }

    /// Trappola D13. Halves of two good ciphertexts for the same node do not
    /// combine into either secret.
    #[test]
    fn halves_of_two_ciphertexts_do_not_combine() {
        let (key, first, first_secret) = genuine();
        let mut later = rng();
        let _ = PostQuantumSuite.encapsulate(&key.public_key(), &mut later);
        let (second, second_secret) = PostQuantumSuite.encapsulate(&key.public_key(), &mut later);
        let mixed = |ml_kem: &[u8; KEM_CIPHERTEXT_LEN], x25519: &[u8; KEM_CIPHERTEXT_LEN]| {
            let mut ciphertext = *ml_kem;
            ciphertext[X25519_AT..].copy_from_slice(&x25519[X25519_AT..]);
            *PostQuantumSuite.decapsulate(&key, &ciphertext).unwrap().as_bytes()
        };
        let secrets = [
            first_secret,
            *second_secret.as_bytes(),
            mixed(&first, &second),
            mixed(&second, &first),
        ];
        for (i, secret) in secrets.iter().enumerate() {
            assert!(!secrets[..i].contains(secret));
        }
    }

    /// SW-046. Every encoding of a point of low order that X25519 accepts.
    #[test]
    fn an_x25519_share_that_contributes_nothing_is_refused() {
        let (key, ciphertext, _) = genuine();
        let mut one = [0; 32];
        one[0] = 1;
        let near_the_prime = |lowest: u8| {
            let mut bytes = [0xff; 32];
            bytes[0] = lowest;
            bytes[31] = 0x7f;
            bytes
        };
        let order_8 = |hex: &str| <[u8; 32]>::try_from(unhex(hex)).unwrap();
        let low_order = [
            [0; 32],
            one,
            order_8("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            order_8("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            near_the_prime(0xec),
            near_the_prime(0xed),
            near_the_prime(0xee),
        ];
        for share in low_order {
            // X25519 ignores the highest bit.
            for highest_bit in [0, 0x80] {
                let mut weak = ciphertext.clone();
                weak[X25519_AT..].copy_from_slice(&share);
                weak[KEM_CIPHERTEXT_LEN - 1] |= highest_bit;
                let outcome = PostQuantumSuite.decapsulate(&key, &weak);
                assert_eq!(outcome.unwrap_err(), AuthenticationFailed);
            }
        }
    }

    /// Coefficients of 12 bits, all below 3,329. Any other encoding of a key
    /// would give two names to the same one.
    #[test]
    fn a_public_key_that_is_not_canonical_is_refused() {
        let genuine: [u8; 1_216] = official().array("1.pk");
        assert!(NodePublicKey::from_bytes(&genuine).is_ok());
        // First and last pair of coefficients: 1,152 bytes hold them all.
        for pair in [0, 1_149] {
            for value in [3_329_u16, 4_095] {
                let mut low = genuine;
                low[pair] = value as u8;
                low[pair + 1] = (low[pair + 1] & 0xf0) | (value >> 8) as u8;
                let mut high = genuine;
                high[pair + 1] = (high[pair + 1] & 0x0f) | (value << 4) as u8;
                high[pair + 2] = (value >> 4) as u8;
                for bytes in [low, high] {
                    assert_eq!(NodePublicKey::from_bytes(&bytes).unwrap_err(), InvalidPublicKey);
                }
            }
        }
    }
}
