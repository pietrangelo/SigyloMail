//! `invitation_v1`: the invitation, the reply card, the derivations around them and
//! the safety code with real cryptography, byte for byte. The format is in the
//! documentation of `vectors/generate_invitation.py`, which knows nothing of this code.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod support;

use std::convert::Infallible;

use sigylomail_client::{
    invitation::{
        CardDigest, CardSecret, Found, Invitation, InvitationChange, InvitationFlowSecret,
        InvitationSchedule, InvitationSecret, InvitationStore, InviterRandom, IssuedInvitation,
        Known, MalformedCard, Mode, Preparation, ReceivedInvitation, ReplyCard, SafetyCode,
        Scanned, Source,
    },
    session::{AuthHash, DhPublic, TranscriptHash},
};
use sigylowire_core::SlotDay;
use sigylowire_crypto::ClientSuite;
use support::{Vectors, rng};
use zeroize::Zeroizing;

const EXPIRY: u32 = 20_029;
const MODES: [(&str, u8, Mode); 2] =
    [("remote", 0x00, Mode::Remote), ("in_person", 0x01, Mode::InPerson)];

fn vectors() -> Vectors {
    Vectors::parse(include_str!("vectors/invitation_v1.txt"))
}

fn secret(vectors: &Vectors, name: &str) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(vectors.array(name))
}

fn auth(vectors: &Vectors, mode: &str) -> AuthHash {
    AuthHash::new(vectors.array(&format!("{mode}.auth_hash")))
}

/// SW-130.
#[test]
fn auth_hash_covers_the_fields_in_the_order_of_the_specification() {
    let vectors = vectors();
    assert_eq!(vectors.array("expiry"), EXPIRY.to_be_bytes());
    let ra = InviterRandom::new(secret(&vectors, "ra"));
    let block = vectors.array("block");
    for (mode, flags, _) in MODES {
        let found = ClientSuite.auth_hash([0x01, flags], SlotDay::new(EXPIRY), &ra, &block);
        assert_eq!(found, auth(&vectors, mode), "{mode}");
    }
}

/// The checksum is that of the last 4 bytes of each code.
#[test]
fn both_checksums_are_those_of_the_specification() {
    let vectors = vectors();
    for (mode, ..) in MODES {
        let code: [u8; 74] = vectors.array(&format!("{mode}.invitation"));
        let head = code[..70].try_into().unwrap();
        assert_eq!(ClientSuite.invitation_checksum(&head), code[70..], "{mode}");
    }
    let card: [u8; 69] = vectors.array("card");
    let head = card[..65].try_into().unwrap();
    assert_eq!(ClientSuite.card_checksum(&head, &auth(&vectors, "in_person")), card[65..]);
}

/// SW-140.
#[test]
fn the_hash_of_the_card_is_that_of_the_specification() {
    let vectors = vectors();
    let [identity, ephemeral] = ["IK_B", "EK_B"].map(|name| DhPublic::new(vectors.array(name)));
    let digest = ClientSuite.card_digest(&identity, &ephemeral);
    assert_eq!(digest, CardDigest::new(vectors.array("card_digest")));
    assert_ne!(ClientSuite.card_digest(&ephemeral, &identity), digest);
}

#[test]
fn the_two_secrets_that_come_from_inv_are_those_of_the_specification() {
    let vectors = vectors();
    let inv = InvitationSecret::new(secret(&vectors, "inv"));
    let conf = CardSecret::new(secret(&vectors, "conf"));
    let oob = ClientSuite.in_person_secret(&inv, &conf);
    assert_eq!(*oob.as_bytes(), vectors.array("in_person.oob_secret"));
    assert_eq!(*ClientSuite.flow_secret(&inv).as_bytes(), vectors.array("pinv"));
}

/// SW-133. The second code has a group below 100, the third begins with a zero.
#[test]
fn the_safety_code_has_the_sixty_digits_of_the_specification() {
    let vectors = vectors();
    let mut leading_zeros = 0;
    for i in 0..3 {
        let th = TranscriptHash::new(vectors.array(&format!("safety{i}.th")));
        let digits: [u8; 60] = vectors.array(&format!("safety{i}.digits"));
        let t: [u8; 60] = vectors.array(&format!("safety{i}.t"));
        assert_eq!(ClientSuite.safety_bytes(&th), Ok(t), "{i}");
        let code = SafetyCode::of(&ClientSuite, &th).unwrap();
        assert_eq!(code.digits(), &digits, "{i}");
        let groups: Vec<String> =
            digits.chunks(5).map(|group| group.iter().map(u8::to_string).collect()).collect();
        assert_eq!(code.to_string(), groups.join(" "), "{i}");
        leading_zeros += groups.iter().filter(|group| group.starts_with('0')).count();
    }
    assert!(leading_zeros >= 2, "the vectors must have a group that starts with zero");
}

/// SW-130, SW-139.
#[test]
fn the_74_bytes_of_an_invitation_are_read_and_written() {
    let vectors = vectors();
    for (name, _, mode) in MODES {
        let code = vectors.bytes(&format!("{name}.invitation"));
        let read = Invitation::parse(&ClientSuite, code).unwrap();
        assert_eq!((read.mode(), read.expiry()), (mode, SlotDay::new(EXPIRY)));
        assert_eq!(read.first_day(), SlotDay::new(EXPIRY - 30));
        assert_eq!(read.encode(&ClientSuite)[..], *code, "{name}");
    }
}

/// SW-141.
#[test]
fn the_69_bytes_of_a_card_are_read_and_written() {
    let vectors = vectors();
    let auth = auth(&vectors, "in_person");
    let card = ReplyCard::parse(&ClientSuite, vectors.bytes("card"), &auth).unwrap();
    assert_eq!(card.encode(&ClientSuite, &auth)[..], *vectors.bytes("card"));
}

struct Disk;

impl InvitationStore for Disk {
    type Error = Infallible;

    fn commit(&mut self, _: InvitationChange<'_>) -> Result<(), Infallible> {
        Ok(())
    }

    fn known(&self, _: &InvitationFlowSecret) -> Result<Option<Known>, Infallible> {
        Ok(None)
    }
}

/// SW-130, SW-140, SW-141 with real keys, from the code to the verified block.
#[test]
fn an_invitation_in_person_reaches_a_verified_block() {
    let (today, mut rng) = (SlotDay::new(20_000), rng());
    let expiry = SlotDay::new(EXPIRY);
    let new = IssuedInvitation::issue(&ClientSuite, Mode::InPerson, expiry, today, &mut rng).ok();
    let issued = new.unwrap().commit(&mut Disk).unwrap();
    let code = issued.invitation().encode(&ClientSuite);
    let opened = ReceivedInvitation::open(&ClientSuite, &code[..], Source::Camera, today).ok();
    let prepared = opened.unwrap().prepare(&ClientSuite, &mut Disk, &mut rng);
    let Ok(Preparation::Ready(replier)) = prepared else {
        panic!("a new invitation was not prepared")
    };
    let card = replier.card(&ClientSuite).unwrap();
    let Ok(Scanned::First(scan)) = issued.scan(&ClientSuite, &card[..], Source::Camera) else {
        panic!("the genuine card was not taken")
    };
    let issued = scan.commit(&mut Disk).unwrap();
    let found = replier.verify(&ClientSuite, &issued.offer()[..], today);
    assert!(matches!(found, Ok(Found::Block { .. })));
}

mod adversary {
    use super::*;

    /// SW-141 with the real checksum: `auth_hash` is not in the card, but counts.
    #[test]
    fn a_card_does_not_pass_for_another_invitation() {
        let vectors = vectors();
        let read =
            |mode| ReplyCard::parse(&ClientSuite, vectors.bytes("card"), &auth(&vectors, mode));
        assert!(read("in_person").is_ok());
        assert_eq!(read("remote").err(), Some(MalformedCard));
    }

    /// SW-130 with the real checksum.
    #[test]
    fn every_flipped_bit_of_an_invitation_is_refused() {
        let vectors = vectors();
        let code = vectors.bytes("in_person.invitation");
        assert!(Invitation::parse(&ClientSuite, code).is_ok());
        for bit in 0..code.len() * 8 {
            let mut flipped = code.to_vec();
            flipped[bit / 8] ^= 1 << (bit % 8);
            assert!(Invitation::parse(&ClientSuite, &flipped).is_err(), "bit {bit}");
        }
    }
}
