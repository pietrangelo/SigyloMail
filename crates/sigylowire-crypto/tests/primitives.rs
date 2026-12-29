//! Published vectors through the adapters of key derivation, header and payload.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

mod support;

use sigylowire_core::{AuthenticationFailed, PAYLOAD_LEN};
use sigylowire_crypto::PostQuantumSuite;
use sigylowire_mix::{
    HeaderCipher, HeaderKeys, KeyDerivation, LayerSecret, PayloadCipher, PayloadKey, Prk,
    SuiteFailure,
};
use support::{Vectors, hmac_sha256, request, sha256, share_a_block, unhex, wide_encrypt};
use zeroize::Zeroizing;

fn array<const N: usize>(hex: &str) -> [u8; N] {
    unhex(hex).try_into().unwrap()
}

/// Shorter keys end with zeros, which is what HMAC itself does to them.
fn key(bytes: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    key[..bytes.len()].copy_from_slice(bytes);
    key
}

fn header_keys(enc: [u8; 32], mac: &[u8]) -> HeaderKeys {
    HeaderKeys::new(Zeroizing::new(enc), key(mac))
}

/// RFC 5869, appendix A, cases 1 to 3. The parts of `info` are only joined, so
/// where they are cut does not matter.
#[test]
fn expansion_reproduces_the_vectors_of_rfc_5869() {
    fn check<const N: usize>(prk: &str, info: &[u8], okm: &str) {
        let prk = Prk::new(Zeroizing::new(array(prk)));
        for cut in 0..=info.len() {
            let (start, end) = info.split_at(cut);
            assert_eq!(
                *PostQuantumSuite.expand::<N>(&prk, &[start, end]).unwrap(),
                array::<N>(okm)
            );
        }
    }
    let case_2_info: Vec<u8> = (0xb0..=0xff).collect();
    check::<42>(
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        &unhex("f0f1f2f3f4f5f6f7f8f9"),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );
    check::<82>(
        "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        &case_2_info,
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c
         59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71
         cc30c58179ec3e87c14c01d5c1f3434f1d87",
    );
    check::<42>(
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
        &[],
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    );
}

/// RFC 5869, section 2.3: at most 255 blocks of SHA-256. Beyond them the library
/// fails, and the adapter must say so instead of returning zeros.
#[test]
fn an_expansion_beyond_the_limit_of_hkdf_is_a_failure() {
    let prk = Prk::new(Zeroizing::new([7; 32]));
    let longest = PostQuantumSuite.expand::<8_160>(&prk, &[b"info"]).unwrap();
    assert_ne!(longest[8_128..], [0; 32]);
    let too_long = PostQuantumSuite.expand::<8_161>(&prk, &[b"info"]);
    assert_eq!(too_long.err(), Some(SuiteFailure));
}

/// The inputs of RFC 5869 are not 32 bytes long, so they do not fit the port.
/// Its section 2.2 defines this step as one HMAC, which other vectors check.
#[test]
fn extraction_is_the_hmac_that_rfc_5869_defines() {
    let secret: [u8; 32] = std::array::from_fn(|i| i as u8);
    for salt in [&b"SigyloWire/1/layer"[..], b"another salt"] {
        let prk = PostQuantumSuite.extract(salt, &LayerSecret::new(Zeroizing::new(secret)));
        assert_eq!(*prk.as_bytes(), hmac_sha256(salt, &secret));
    }
}

/// FIPS 180-4: empty message, "abc" and two blocks.
#[test]
fn the_digest_is_sha_256() {
    for (message, expected) in [
        ("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ] {
        assert_eq!(PostQuantumSuite.digest(message.as_bytes()), array(expected));
    }
}

/// RFC 8439, appendix A.1, vectors 1 to 4: all with a zero nonce. Those with a
/// counter above 0 are later blocks of the same stream.
#[test]
fn header_encryption_reproduces_the_keystream_of_rfc_8439() {
    let mut last_byte_1 = [0; 32];
    last_byte_1[31] = 1;
    let mut second_byte_ff = [0; 32];
    second_byte_ff[1] = 0xff;
    for (enc, block, expected) in [
        (
            [0; 32],
            0,
            "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7
             da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
        ),
        (
            [0; 32],
            1,
            "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed
             29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f",
        ),
        (
            last_byte_1,
            1,
            "3aeb5224ecf849929b9d828db1ced4dd832025e8018b8160b82284f3c949aa5a
             8eca00bbb4a73bdad192b5c42f73f2fd4e273644c8b36125a64addeb006c13a0",
        ),
        (
            second_byte_ff,
            2,
            "72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca
             13b25aa26cb4a648cb9b9d1be65b2c0924a66c54d545ec1b7374f4872e99f096",
        ),
    ] {
        let mut body = [0; 192];
        let _ = PostQuantumSuite.seal(&header_keys(enc, &[]), &[], &mut body);
        assert_eq!(body[block * 64..][..64], unhex(expected));
    }
}

/// RFC 4231, cases 1 to 4: the keys that fit in 32 bytes. Cutting the
/// associated data in parts changes nothing.
#[test]
fn the_header_mac_reproduces_the_vectors_of_rfc_4231() {
    let case_4_key: Vec<u8> = (1..=25).collect();
    let cases: [(&[u8], &[u8], &str); 4] = [
        (
            &[0x0b; 20],
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            &[0xaa; 20],
            &[0xdd; 50],
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        ),
        (
            &case_4_key,
            &[0xcd; 50],
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        ),
    ];
    for (mac_key, message, expected) in cases {
        for cut in 0..=message.len() {
            let (start, end) = message.split_at(cut);
            let mac = PostQuantumSuite.seal(&header_keys([7; 32], mac_key), &[start, end], &mut []);
            assert_eq!(mac, array(expected));
        }
    }
}

/// Encrypt-then-MAC: the MAC covers what travels, not the plaintext.
#[test]
fn the_header_mac_covers_the_encrypted_body() {
    let keys = header_keys([7; 32], &[8; 32]);
    let mut body = *b"forty bytes of routing, then more layers";
    let mac = PostQuantumSuite.seal(&keys, &[b"prefix", b"ciphertext"], &mut body);
    assert_ne!(body, *b"forty bytes of routing, then more layers");
    assert_eq!(mac, hmac_sha256(&[8; 32], &[&b"prefixciphertext"[..], &body].concat()));
    PostQuantumSuite.open(&keys, &[b"prefixciphertext"], &mut body, &mac).unwrap();
    assert_eq!(body, *b"forty bytes of routing, then more layers");
}

fn pattern() -> Box<[u8; PAYLOAD_LEN]> {
    Box::new(std::array::from_fn(|i| (i % 251) as u8))
}

fn payload_key() -> [u8; 192] {
    std::array::from_fn(|i| i as u8)
}

/// The published vector is 512 bytes long and the port takes whole payloads
/// only. It checks the composition of the tests, which then checks the adapter.
#[test]
fn the_payload_cipher_agrees_with_a_composition_that_passes_the_published_vector() {
    let vector = Vectors::parse(include_str!("vectors/lioness_published.txt"));
    let mut block = vector.bytes("input").to_vec();
    wide_encrypt(&vector.array("key"), &mut block);
    assert!(block == vector.bytes("output"));

    let mut expected = pattern();
    wide_encrypt(&payload_key(), &mut expected[..]);
    // From the Python composition in `vectors/generate.py`, on the same input.
    assert_eq!(
        sha256(&expected[..]),
        array("26b5bbff3718120878f0036ae79f3fb2d9b7e72fda8c7bf78c8d0798a630d257")
    );
    let mut payload = pattern();
    let key = PayloadKey::new(Zeroizing::new(payload_key()));
    PostQuantumSuite.encrypt(&key, &mut payload).unwrap();
    assert!(payload == expected);
    PostQuantumSuite.decrypt(&key, &mut payload).unwrap();
    assert!(payload == pattern());
}

mod adversary {
    use super::*;

    /// SW-034. Every bit of the MAC counts, and so does the key. The body is
    /// still encrypted afterwards: nothing was decrypted on trust.
    #[test]
    fn a_forged_header_is_refused_and_left_encrypted() {
        let keys = header_keys([7; 32], &[8; 32]);
        let mut sealed = [0x55; 40];
        let mac = PostQuantumSuite.seal(&keys, &[b"ad"], &mut sealed);
        let mut opened = sealed;
        PostQuantumSuite.open(&keys, &[b"ad"], &mut opened, &mac).unwrap();
        assert_eq!(opened, [0x55; 40]);

        let refused = |keys: &HeaderKeys, ad: &[u8], body: [u8; 40], mac: &[u8; 32]| {
            let mut untouched = body;
            let outcome = PostQuantumSuite.open(keys, &[ad], &mut untouched, mac);
            assert_eq!(outcome, Err(AuthenticationFailed));
            assert_eq!(untouched, body);
        };
        for bit in 0..256 {
            let mut forged = mac;
            forged[bit / 8] ^= 1 << (bit % 8);
            refused(&keys, b"ad", sealed, &forged);
        }
        for bit in 0..320 {
            let mut changed = sealed;
            changed[bit / 8] ^= 1 << (bit % 8);
            refused(&keys, b"ad", changed, &mac);
        }
        let mut truncated = mac;
        truncated[16..].fill(0);
        refused(&keys, b"ad", sealed, &truncated);
        refused(&keys, b"", sealed, &mac);
        refused(&keys, b"ae", sealed, &mac);
        refused(&header_keys([7; 32], &[9; 32]), b"ad", sealed, &mac);
    }

    /// SW-036, trappole D07 and M09. One bit anywhere, in either half of the
    /// block, and neither the zeros nor any piece of the request survive.
    #[test]
    fn one_flipped_bit_makes_the_whole_payload_random() {
        let key = PayloadKey::new(Zeroizing::new(payload_key()));
        let inner = [&[0; 16][..], request().as_bytes()].concat();
        let mut genuine: Box<[u8; PAYLOAD_LEN]> = inner.clone().try_into().unwrap();
        PostQuantumSuite.encrypt(&key, &mut genuine).unwrap();
        let mut opened = genuine.clone();
        PostQuantumSuite.decrypt(&key, &mut opened).unwrap();
        assert!(opened[..] == inner);

        for at in [0, 15, 16, 31, 32, 33, 5_000, PAYLOAD_LEN - 1] {
            let mut marked = genuine.clone();
            marked[at] ^= 1;
            PostQuantumSuite.decrypt(&key, &mut marked).unwrap();
            assert_ne!(marked[..16], [0; 16]);
            assert!(!share_a_block(&marked[..], &inner));
            // Two random bytes agree once in 256: about 45 in the whole block.
            let equal = marked.iter().zip(&inner).filter(|(a, b)| a == b).count();
            assert!(equal < 150, "{equal} bytes survived a flip at {at}");
        }
    }
}
