//! X25519, ML-KEM-1024, the key schedule and the message cipher behind the ports
//! of the end-to-end session: official vectors, then abuse.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

mod support;

use hkdf::Hkdf;
use sha2::Sha256;
use sigylomail_client::session::{
    AuthHash, ChainKey, DhPublic, DhSecret, DhShared, DiffieHellman, Envelope, EnvelopeKeys, Fresh,
    FreshRandom, HandshakeSecrets, InvalidKemPublic, KemCiphertext, KemField, KemPublic, KemSeed,
    KemShared, MessageCipher, MessageKey, NonContributory, OobSecret, OpenError, Plaintext,
    PublicBlock, RootContext, RootKey, RootSecrets, SessionKem, SessionKeySchedule, TranscriptHash,
};
use sigylowire_crypto::ClientSuite;
use support::{Script, Vectors, hmac_sha256, rng, sha256, stream, unhex};
use zeroize::Zeroizing;

fn array<const N: usize>(hex: &str) -> [u8; N] {
    unhex(hex).try_into().unwrap()
}

fn agree(private: [u8; 32], public: [u8; 32]) -> Result<[u8; 32], NonContributory> {
    let shared =
        ClientSuite.agree(&DhSecret::new(Zeroizing::new(private)), &DhPublic::new(public))?;
    Ok(*shared.as_bytes())
}

fn seed(bytes: &[u8]) -> KemSeed {
    KemSeed::new(Zeroizing::new(bytes.try_into().unwrap()))
}

/// RFC 7748, §5.2.
#[test]
fn x25519_reproduces_the_function_vectors_of_rfc_7748() {
    for (scalar, point, expected) in [
        (
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        ),
        (
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
        ),
    ] {
        assert_eq!(agree(array(scalar), array(point)), Ok(array(expected)));
    }
    let mut nine = [0; 32];
    nine[0] = 9;
    let (mut scalar, mut point) = (nine, nine);
    for round in 1..=1_000 {
        (scalar, point) = (agree(scalar, point).unwrap(), scalar);
        if round == 1 {
            let expected = "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079";
            assert_eq!(scalar, array(expected));
        }
    }
    let expected = "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51";
    assert_eq!(scalar, array(expected));
}

/// RFC 7748, §6.1.
#[test]
fn x25519_key_pairs_reproduce_the_exchange_of_rfc_7748() {
    let (alice, bob) = (
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    );
    let public = |private: &str| {
        let mut script = Script(unhex(private));
        let (secret, public) = ClientSuite.generate_dh(&mut script);
        assert_eq!(script.0, []);
        assert_eq!(secret.as_bytes()[..], unhex(private), "the secret is kept before clamping");
        *public.as_bytes()
    };
    let expected = [
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
    ];
    assert_eq!([public(alice), public(bob)], expected.map(array));
    let shared = array("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(agree(array(alice), public(bob)), Ok(shared));
    assert_eq!(agree(array(bob), public(alice)), Ok(shared));
}

/// SW-111.
#[test]
fn x25519_agrees_with_wycheproof_and_refuses_every_zero_result() {
    let vectors = Vectors::parse(include_str!("vectors/x25519_wycheproof.txt"));
    let mut refused = 0;
    for i in 0..85 {
        let field = |name| vectors.array(&format!("x{i}.{name}"));
        let shared: [u8; 32] = field("shared");
        let expected = if shared == [0; 32] { Err(NonContributory) } else { Ok(shared) };
        refused += usize::from(expected.is_err());
        assert_eq!(agree(field("private"), field("public")), expected, "x{i}");
    }
    assert_eq!(refused, 31);
}

/// FIPS 203, algorithm 16, from the seed `d | z`.
#[test]
fn ml_kem_key_generation_reproduces_the_vectors_of_nist() {
    let vectors = Vectors::parse(include_str!("vectors/mlkem1024_acvp_keys.txt"));
    for i in 0..4 {
        let field = |name| vectors.bytes(&format!("keygen{i}.{name}"));
        let bytes = [field("d"), field("z")].concat();
        let mut script = Script(bytes.clone());
        let (seed, public) = ClientSuite.generate_kem(&mut script);
        assert_eq!(script.0, []);
        assert!(seed.as_bytes()[..] == bytes);
        assert!(public.as_bytes()[..] == *field("ek"));
    }
}

#[test]
fn ml_kem_encapsulation_reproduces_the_vectors_of_nist() {
    let vectors = Vectors::parse(include_str!("vectors/mlkem1024_acvp_secrets.txt"));
    for i in 0..3 {
        let field = |name| vectors.bytes(&format!("encaps{i}.{name}"));
        let to = KemPublic::new(field("ek").try_into().unwrap());
        let mut script = Script(field("m").to_vec());
        let (ciphertext, shared) = ClientSuite.encapsulate(&to, &mut script).unwrap();
        assert_eq!(script.0, []);
        assert!(ciphertext.as_bytes()[..] == *field("c"));
        assert_eq!(shared.as_bytes()[..], *field("k"));
    }
}

/// Trap D10: an altered ciphertext gives the secret of FIPS 203 for that case,
/// not an error.
#[test]
fn ml_kem_decapsulation_reproduces_the_vectors_of_nist_and_wycheproof() {
    let nist = Vectors::parse(include_str!("vectors/mlkem1024_acvp_secrets.txt"));
    let wycheproof = Vectors::parse(include_str!("vectors/mlkem1024_wycheproof.txt"));
    let decapsulate = |seed: KemSeed, ciphertext: &[u8]| {
        let ciphertext = KemCiphertext::new(ciphertext.try_into().unwrap());
        *ClientSuite.decapsulate(&seed, &ciphertext).as_bytes()
    };
    for i in 0..6 {
        let field = |name| nist.bytes(&format!("decaps{i}.{name}"));
        let seed = seed(&[field("d"), field("z")].concat());
        assert_eq!(decapsulate(seed, field("c"))[..], *field("k"), "NIST {i}");
    }
    for i in 0..4 {
        let field = |name| wycheproof.bytes(&format!("decaps{i}.{name}"));
        assert_eq!(decapsulate(seed(field("seed")), field("c"))[..], *field("K"), "Wycheproof {i}");
    }
}

/// SW-110, SW-123.
#[test]
fn the_modulus_check_agrees_with_nist_and_wycheproof() {
    let nist = Vectors::parse(include_str!("vectors/mlkem1024_acvp_keys.txt"));
    let wycheproof = Vectors::parse(include_str!("vectors/mlkem1024_wycheproof.txt"));
    let key = |bytes: &[u8]| KemPublic::new(bytes.try_into().unwrap());
    for i in 0..2 {
        assert_eq!(ClientSuite.check(&key(nist.bytes(&format!("valid{i}.ek")))), Ok(()));
    }
    for i in 0..4 {
        for bad in [
            key(nist.bytes(&format!("invalid{i}.ek"))),
            key(wycheproof.bytes(&format!("overflow{i}.ek"))),
        ] {
            assert_eq!(ClientSuite.check(&bad), Err(InvalidKemPublic));
            assert_eq!(ClientSuite.encapsulate(&bad, &mut rng()).err(), Some(InvalidKemPublic));
        }
    }
}

/// `HKDF-Expand` of the libraries that the published vectors already check.
fn expand<const N: usize>(prk: &[u8], info: &[&[u8]]) -> [u8; N] {
    let mut okm = [0; N];
    Hkdf::<Sha256>::from_prk(prk).unwrap().expand(&info.concat(), &mut okm).unwrap();
    okm
}

fn secret(byte: u8) -> Zeroizing<[u8; 32]> {
    Zeroizing::new([byte; 32])
}

fn label(text: &str) -> Vec<u8> {
    format!("SigyloWire/1/e2e/{text}").into_bytes()
}

/// RFC 0003, §3, written out a second time.
#[test]
fn the_handshake_is_derived_as_the_text_says() {
    let block = PublicBlock::new(
        DhPublic::new([1; 32]),
        DhPublic::new([2; 32]),
        KemPublic::new([3; 1_568]),
    );
    let kem = KemField::new([4; 1_632]);
    let th = ClientSuite.transcript(&AuthHash::new([5; 32]), &block, &kem);
    let hashed = [&label("transcript")[..], &[5; 32], &block.encode()[..], &[4; 1_632]].concat();
    assert_eq!(*th.as_bytes(), sha256(&hashed));

    let secrets = HandshakeSecrets {
        identity_prekey: DhShared::new(secret(6)),
        ephemeral_identity: DhShared::new(secret(7)),
        ephemeral_prekey: DhShared::new(secret(8)),
        kem: KemShared::new(secret(9)),
    };
    let oob = OobSecret::new(secret(10));
    let (root, flow_seed) = ClientSuite.handshake(&oob, secrets, &th).unwrap();
    let ikm = [&label("handshake")[..], &[6; 32], &[7; 32], &[8; 32], &[9; 32]].concat();
    let hs = hmac_sha256(&[10; 32], &ikm);
    let okm: [u8; 64] = expand(&hs, &[&label("session"), th.as_bytes()]);
    assert_eq!(root.as_bytes()[..], okm[..32]);
    assert_eq!(flow_seed.as_bytes()[..], okm[32..]);
}

fn root_step(root: u8, secrets: RootSecrets, step: u32, changed: Option<usize>) -> [[u8; 32]; 2] {
    // One bit of the context may differ: th, R_s, R_{s-1}, kem_s.
    let byte = |i: usize| if changed == Some(i) { 0x80 } else { 0 };
    let mut kem = [14; 1_632];
    kem[1_631] ^= byte(3);
    let context = RootContext {
        th: &TranscriptHash::new([11 ^ byte(0); 32]),
        step,
        ratchet: &DhPublic::new([12 ^ byte(1); 32]),
        previous: &DhPublic::new([13 ^ byte(2); 32]),
        kem: &KemField::new(kem),
    };
    let (root, chain) = ClientSuite.root(&RootKey::new(secret(root)), secrets, &context).unwrap();
    [*root.as_bytes(), *chain.as_bytes()]
}

fn classical(dh: u8) -> RootSecrets {
    RootSecrets::Classical(DhShared::new(secret(dh)))
}

fn hybrid(dh: u8, ss: u8) -> RootSecrets {
    RootSecrets::Hybrid(DhShared::new(secret(dh)), KemShared::new(secret(ss)))
}

/// RFC 0003, §4.
#[test]
fn a_root_step_is_derived_as_the_text_says() {
    for (secrets, ikm, step) in [
        (classical(1), vec![1; 32], 1_u32),
        (hybrid(1, 2), [[1; 32], [2; 32]].concat(), 0x0102_0304),
    ] {
        let prk = hmac_sha256(&[3; 32], &ikm);
        let info: [&[u8]; 6] = [
            &label("root"),
            &[11; 32],
            &step.to_be_bytes(),
            &[12; 32],
            &[13; 32],
            &sha256(&[14; 1_632]),
        ];
        let okm: [u8; 64] = expand(&prk, &info);
        assert_eq!(root_step(3, secrets, step, None).concat(), okm);
    }
}

/// SW-113, trap D09. The keys of the steps after come from the root key.
#[test]
fn changing_one_secret_of_a_step_changes_its_keys_and_all_the_later_ones() {
    let genuine = root_step(3, hybrid(1, 2), 2, None);
    let later = |root: [u8; 32]| {
        let context = RootContext {
            th: &TranscriptHash::new([11; 32]),
            step: 3,
            ratchet: &DhPublic::new([15; 32]),
            previous: &DhPublic::new([12; 32]),
            kem: &KemField::new([16; 1_632]),
        };
        let root = RootKey::new(Zeroizing::new(root));
        let (root, chain) = ClientSuite.root(&root, classical(5), &context).unwrap();
        [*root.as_bytes(), *chain.as_bytes()]
    };
    for changed in [
        root_step(3, hybrid(9, 2), 2, None),
        root_step(3, hybrid(1, 9), 2, None),
        root_step(9, hybrid(1, 2), 2, None),
        root_step(3, classical(1), 2, None),
        root_step(3, hybrid(1, 2), 4, None),
        root_step(3, hybrid(1, 2), 2, Some(0)),
        root_step(3, hybrid(1, 2), 2, Some(1)),
        root_step(3, hybrid(1, 2), 2, Some(2)),
        root_step(3, hybrid(1, 2), 2, Some(3)),
    ] {
        assert_ne!(changed[0], genuine[0]);
        assert_ne!(changed[1], genuine[1]);
        let (changed, genuine) = (later(changed[0]), later(genuine[0]));
        assert_ne!(changed[0], genuine[0]);
        assert_ne!(changed[1], genuine[1]);
    }
}

fn pattern() -> [u8; 4_096] {
    std::array::from_fn(|i| (i % 251) as u8)
}

fn plaintext() -> Plaintext {
    Plaintext::new(Zeroizing::new(pattern()))
}

/// RFC 0003, §5.
#[test]
fn chain_and_message_keys_are_derived_as_the_text_says() {
    let (next, key) = ClientSuite.chain(&ChainKey::new(secret(1))).unwrap();
    let okm: [u8; 64] = expand(&[1; 32], &[&label("chain")]);
    assert_eq!([*next.as_bytes(), *key.as_bytes()].concat(), okm);

    let fresh = ClientSuite.fresh(&key, &FreshRandom::new(secret(2)), &plaintext()).unwrap();
    let expected: [u8; 32] = expand(&okm[32..], &[&label("fresh"), &[2; 32], &pattern()]);
    assert_eq!(*fresh.as_bytes(), expected);

    let keys = ClientSuite.envelope_keys(key, &fresh).unwrap();
    let expected: [u8; 64] = expand(&okm[32..], &[&label("message"), fresh.as_bytes()]);
    assert_eq!(*keys.as_bytes(), expected);
}

/// SW-115: neither half of what enters `fresh` is optional.
#[test]
fn fresh_depends_on_the_randomness_and_on_every_byte_of_the_plaintext() {
    let fresh = |key: u8, rnd: u8, text: [u8; 4_096]| {
        let text = Plaintext::new(Zeroizing::new(text));
        let (key, rnd) = (MessageKey::new(secret(key)), FreshRandom::new(secret(rnd)));
        *ClientSuite.fresh(&key, &rnd, &text).unwrap().as_bytes()
    };
    let genuine = fresh(1, 2, pattern());
    assert_ne!(fresh(3, 2, pattern()), genuine);
    assert_ne!(fresh(1, 3, pattern()), genuine);
    for at in [0, 31, 32, 2_048, 4_095] {
        let mut text = pattern();
        text[at] ^= 1;
        assert_ne!(fresh(1, 2, text), genuine, "byte {at}");
    }
}

#[test]
fn the_digest_of_a_step_covers_its_ratchet_key_and_its_kem_field() {
    let digest = |ratchet: u8, kem: u8| {
        let kem = KemField::new([kem; 1_632]);
        *ClientSuite.step_digest(&DhPublic::new([ratchet; 32]), &kem).as_bytes()
    };
    assert_eq!(digest(1, 2), sha256(&[&[1; 32][..], &[2; 1_632]].concat()));
}

const HEAD: [u8; 1_712] = {
    let mut head = [0; 1_712];
    (head[0], head[1]) = (1, 1);
    head
};

fn envelope_keys() -> EnvelopeKeys {
    let mut keys = Zeroizing::new([21; 64]);
    keys[32..].fill(22);
    EnvelopeKeys::new(keys)
}

fn th() -> TranscriptHash {
    TranscriptHash::new([23; 32])
}

fn sealed() -> Vec<u8> {
    let (ciphertext, tag) = ClientSuite.seal(envelope_keys(), &th(), &HEAD, &plaintext()).unwrap();
    [&HEAD[..], &ciphertext[..], tag.as_bytes()].concat()
}

/// RFC 0003, §5: ChaCha20 from counter 0 with a zero nonce, then HMAC over
/// everything that travels.
#[test]
fn an_envelope_is_encrypted_and_then_authenticated_as_the_text_says() {
    let bytes = sealed();
    let mut expected = pattern();
    stream(&[21; 32], &mut expected);
    assert!(bytes[1_712..5_808] == expected);
    let signed = [&label("tag")[..], &[23; 32], &bytes[..5_808]].concat();
    assert_eq!(bytes[5_808..], hmac_sha256(&[22; 32], &signed));

    let opened =
        ClientSuite.open(envelope_keys(), &th(), &Envelope::parse(&bytes).unwrap()).unwrap();
    assert!(*opened.as_bytes() == pattern());
}

mod adversary {
    use super::*;

    fn refused(keys: EnvelopeKeys, th: &TranscriptHash, bytes: &[u8]) -> bool {
        let envelope = Envelope::parse(bytes).unwrap();
        ClientSuite.open(keys, th, &envelope).err() == Some(OpenError::NotAuthentic)
    }

    /// SW-117: every bit of the tag, and a tag of which only a half is right.
    #[test]
    fn the_whole_tag_counts() {
        let genuine = sealed();
        for bit in 0..256 {
            let mut bytes = genuine.clone();
            bytes[5_808 + bit / 8] ^= 1 << (bit % 8);
            assert!(refused(envelope_keys(), &th(), &bytes), "bit {bit}");
        }
        for half in [5_808..5_824, 5_824..5_840] {
            let mut bytes = genuine.clone();
            bytes[half].fill(0);
            assert!(refused(envelope_keys(), &th(), &bytes));
        }
    }

    /// SW-117, on the fields that `Envelope::parse` lets change.
    #[test]
    fn the_tag_covers_the_handshake_the_header_and_the_ciphertext() {
        let genuine = sealed();
        for at in (15..5_808).step_by(37).chain([16, 47, 48, 79, 80, 1_711, 1_712, 5_807]) {
            let mut bytes = genuine.clone();
            bytes[at] ^= 1;
            assert!(refused(envelope_keys(), &th(), &bytes), "byte {at}");
        }
        assert!(refused(envelope_keys(), &TranscriptHash::new([24; 32]), &genuine));
        let other_mac = EnvelopeKeys::new(Zeroizing::new([21; 64]));
        assert!(refused(other_mac, &th(), &genuine));
    }

    /// Trap D10, and SW-123: a flipped bit in the ciphertext is silent, and each
    /// one gives another secret.
    #[test]
    fn an_altered_kem_ciphertext_gives_another_secret_and_no_error() {
        let mut rng = rng();
        let (seed, public) = ClientSuite.generate_kem(&mut rng);
        let (ciphertext, shared) = ClientSuite.encapsulate(&public, &mut rng).unwrap();
        assert_eq!(ClientSuite.decapsulate(&seed, &ciphertext).as_bytes(), shared.as_bytes());
        for at in [0, 700, 1_567] {
            let mut bytes = *ciphertext.as_bytes();
            bytes[at] ^= 1;
            let other = ClientSuite.decapsulate(&seed, &KemCiphertext::new(bytes));
            assert_ne!(other.as_bytes(), shared.as_bytes());
        }
    }
}

/// Only so that `Fresh` is built from outside, as a recipient does.
#[test]
fn a_recipient_uses_fresh_as_it_arrived() {
    let keys = |fresh: u8| {
        let (key, fresh) = (MessageKey::new(secret(1)), Fresh::new([fresh; 32]));
        *ClientSuite.envelope_keys(key, &fresh).unwrap().as_bytes()
    };
    let expected: [u8; 64] = expand(&[1; 32], &[&label("message"), &[7; 32]]);
    assert_eq!(keys(7), expected);
    assert_ne!(keys(8), keys(7));
}
