//! `invitation_v1`: the invitation, the reply card, the derivations around them and
//! the safety code with real cryptography, byte for byte. The format is in the
//! documentation of `vectors/generate_invitation.py`, which knows nothing of this code.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod support;

use std::convert::Infallible;

use rand_core::CryptoRng;
use sigylomail_client::{
    contact::{
        ContactChange, ContactEffect, ContactStore, Content, ContentKind, Disposition, MessageId,
        Opened, Unread,
    },
    invitation::{
        Answer, CardDigest, CardSecret, Invitation, InvitationChange, InvitationFlowSecret,
        InvitationSchedule, InvitationSecret, InvitationStore, InviterRandom, IssuedInvitation,
        Known, MalformedCard, Mode, Preparation, ReceivedInvitation, RefusedReply, Replier,
        ReplyCard, SafetyCode, Scanned, Source,
    },
    session::{AuthHash, DhPublic, Envelope, ReceiveError, Record, Refusal, TranscriptHash},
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

/// The mail that each side sees or has aside, and its contact after a restart.
#[derive(Default)]
struct Contacts {
    record: Vec<u8>,
    inbox: Vec<Vec<u8>>,
    held: Vec<Vec<u8>>,
}

impl ContactStore for Contacts {
    type Error = Infallible;

    fn commit(&mut self, change: ContactChange<'_>) -> Result<(), Infallible> {
        let ContactChange::Saved { contact, effect } = change else {
            *self = Self::default();
            return Ok(());
        };
        self.record = contact.as_bytes().to_vec();
        match effect {
            ContactEffect::Received { message: Disposition::Deliver { content: mail, .. } } => {
                self.inbox.push(mail.data().to_vec());
            }
            ContactEffect::Received { message: Disposition::Hold { content: mail, .. } } => {
                self.held.push(mail.data().to_vec());
            }
            ContactEffect::Confirmed => self.inbox.append(&mut self.held),
            _ => {}
        }
        Ok(())
    }
}

impl Contacts {
    fn restart(&self) -> Opened {
        let record = Record::new(Zeroizing::new(self.record[..].into()));
        Opened::import(&record).unwrap()
    }
}

const TODAY: SlotDay = SlotDay::new(20_000);

fn mail(text: &[u8]) -> Content {
    Content::new(ContentKind::Mail, MessageId::new([0x42; 16]), &[], text).unwrap()
}

fn issued(mode: Mode, rng: &mut impl CryptoRng) -> IssuedInvitation {
    let expiry = SlotDay::new(EXPIRY);
    IssuedInvitation::issue(&ClientSuite, &mut Disk, mode, expiry, TODAY, rng)
        .unwrap_or_else(|error| panic!("a valid invitation was not issued: {error}"))
}

/// A replier that reads this code from the camera.
fn prepared(code: &[u8], rng: &mut impl CryptoRng) -> Replier {
    let opened = ReceivedInvitation::open(&ClientSuite, code, Source::Camera, TODAY).ok();
    let prepared = opened.unwrap().prepare(&ClientSuite, &mut Disk, TODAY, rng);
    let Ok(Preparation::Ready(replier)) = prepared else {
        panic!("a new invitation was not prepared")
    };
    replier
}

fn scanned(issued: IssuedInvitation, card: &[u8]) -> IssuedInvitation {
    match issued.scan(&ClientSuite, &mut Disk, card, Source::Camera, TODAY) {
        Ok(Scanned::Ready(issued)) => issued,
        _ => panic!("the genuine card was not taken"),
    }
}

/// The reply, saved. Checks that the card can still be shown.
fn reply(replier: Replier, offer: &[u8], rng: &mut impl CryptoRng) -> (Contacts, Envelope) {
    let card = replier.card(&ClientSuite);
    match replier.reply(&ClientSuite, offer, TODAY, rng) {
        Ok(Answer::Reply(reply)) => {
            let mut store = Contacts::default();
            let (_, envelope, shown) = reply.commit(&mut store).unwrap();
            let shown = shown.map(|card| card.encode(&ClientSuite));
            assert!(shown == card, "not the card of before the reply");
            (store, envelope)
        }
        Ok(Answer::Used(_)) => panic!("an offer was taken for the marker"),
        Err(error) => panic!("no reply to a genuine offer: {error:?}"),
    }
}

/// From the code to a contact on each side, both after a restart.
fn meet(mode: Mode, rng: &mut impl CryptoRng) -> (Contacts, Contacts) {
    let mut alice = issued(mode, rng);
    let bruno = prepared(&alice.invitation().encode(&ClientSuite)[..], rng);
    let card = bruno.card(&ClientSuite);
    assert_eq!(card.is_some(), mode == Mode::InPerson);
    if let Some(card) = card {
        alice = scanned(alice, &card[..]);
    }
    let (theirs, envelope) = reply(bruno, &alice.offer()[..], rng);
    let accepted = alice.accept(&ClientSuite, envelope.as_bytes(), TODAY);
    let accepted = accepted.unwrap_or_else(|error| panic!("{mode:?}: {error:?}"));
    let mut ours = Contacts::default();
    let (_, first) = accepted.commit(&mut ours).ok().unwrap();
    let expected = (mode == Mode::InPerson).then_some(ContentKind::Filler);
    assert_eq!(first.map(|content| content.kind()), expected);
    (ours, theirs)
}

/// SW-130, SW-133, SW-140, SW-141 with real cryptography: from the code to mail.
#[test]
fn an_invitation_in_person_leads_both_sides_to_write_to_each_other() {
    let mut rng = rng();
    let (mut ours, mut theirs) = meet(Mode::InPerson, &mut rng);
    let (Opened::Confirmed(mut alice), Opened::Confirmed(mut bruno)) =
        (ours.restart(), theirs.restart())
    else {
        panic!("a contact met in person is pending")
    };
    assert_eq!(alice.safety_code(&ClientSuite).unwrap(), bruno.safety_code(&ClientSuite).unwrap());
    let sent = alice.write(&ClientSuite, &mut ours, &mail(b"ciao"), &mut rng).unwrap();
    // Mail reaches the user through the store.
    assert!(bruno.receive(&ClientSuite, &mut theirs, sent.as_bytes()).unwrap().is_none());
    let sent = bruno.write(&ClientSuite, &mut theirs, &mail(b"hello"), &mut rng).unwrap();
    assert!(alice.receive(&ClientSuite, &mut ours, sent.as_bytes()).unwrap().is_none());
    assert_eq!((ours.inbox, theirs.inbox), (vec![b"hello".to_vec()], vec![b"ciao".to_vec()]));
}

/// SW-134, SW-143 with real cryptography.
#[test]
fn a_remote_invitation_leads_to_mail_only_after_the_codes_are_compared() {
    let mut rng = rng();
    let (mut ours, mut theirs) = meet(Mode::Remote, &mut rng);
    let (Opened::Pending(alice), Opened::Pending(bruno)) = (ours.restart(), theirs.restart())
    else {
        panic!("a remote contact is confirmed")
    };
    assert_eq!(alice.safety_code(&ClientSuite).unwrap(), bruno.safety_code(&ClientSuite).unwrap());
    let mut bruno = bruno.confirm(&mut theirs, TODAY).ok().unwrap();
    let sent = bruno.write(&ClientSuite, &mut theirs, &mail(b"hello"), &mut rng).unwrap();
    let mut alice = alice.receive(&ClientSuite, &mut ours, sent.as_bytes(), TODAY).ok().unwrap();
    assert_eq!((ours.inbox.len(), ours.held.len()), (0, 1));
    let filler = alice.filler(&ClientSuite, &mut ours, TODAY, &mut rng).unwrap();
    let read = bruno.receive(&ClientSuite, &mut theirs, filler.as_bytes()).unwrap().unwrap();
    assert_eq!(read.kind(), ContentKind::Filler);
    let mut alice = alice.confirm(&mut ours, TODAY).ok().unwrap();
    assert_eq!((&ours.inbox[..], ours.held.len()), (&[b"hello".to_vec()][..], 0));
    let sent = alice.write(&ClientSuite, &mut ours, &mail(b"ciao"), &mut rng).unwrap();
    assert!(bruno.receive(&ClientSuite, &mut theirs, sent.as_bytes()).unwrap().is_none());
    assert_eq!(theirs.inbox, [b"ciao".to_vec()]);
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

    /// SW-141 with real cryptography. Mallory has read the code, and finds the genuine
    /// reply: her own is refused, also with the keys of the card in it.
    #[test]
    fn in_person_whoever_has_only_the_code_opens_no_session() {
        let mut rng = rng();
        let alice = issued(Mode::InPerson, &mut rng);
        let code = alice.invitation().encode(&ClientSuite);
        let [bruno, mallory] = [(); 2].map(|()| prepared(&code[..], &mut rng));
        let alice = scanned(alice, &bruno.card(&ClientSuite).unwrap()[..]);
        let (_, genuine) = reply(bruno, &alice.offer()[..], &mut rng);
        let (_, hers) = reply(mallory, &alice.offer()[..], &mut rng);
        // Bytes 80 to 144 are `IK_B` and `EK_B`.
        let (genuine, hers) = (genuine.as_bytes(), hers.as_bytes());
        let spliced = [&hers[..80], &genuine[80..144], &hers[144..]].concat();
        let refused = alice.accept(&ClientSuite, &hers[..], TODAY).err().unwrap();
        assert_eq!(refused.error, RefusedReply::NotTheCard);
        let refused = refused.invitation.accept(&ClientSuite, &spliced, TODAY).err().unwrap();
        let diverged = ReceiveError::Refused(Refusal::Diverged);
        assert_eq!(refused.error, RefusedReply::Handshake(diverged));
        assert!(refused.invitation.accept(&ClientSuite, &genuine[..], TODAY).is_ok());
    }

    /// SW-143, SW-144 with real cryptography. Remote, the same Mallory gets a contact, and
    /// no mail: her code is another one than that of Bruno.
    #[test]
    fn remote_whoever_has_only_the_code_gets_a_contact_that_does_not_write() {
        let mut rng = rng();
        let alice = issued(Mode::Remote, &mut rng);
        let code = alice.invitation().encode(&ClientSuite);
        let [bruno, mallory] = [(); 2].map(|()| prepared(&code[..], &mut rng));
        let (bruno, _) = reply(bruno, &alice.offer()[..], &mut rng);
        let (_, hers) = reply(mallory, &alice.offer()[..], &mut rng);
        let accepted = alice.accept(&ClientSuite, hers.as_bytes(), TODAY).ok().unwrap();
        let mut ours = Contacts::default();
        let Ok((Opened::Pending(alice), None)) = accepted.commit(&mut ours) else {
            panic!("a remote contact is confirmed, or shows its first message")
        };
        let Opened::Pending(bruno) = bruno.restart() else { panic!("confirmed by nobody") };
        assert_ne!(alice.safety_code(&ClientSuite), bruno.safety_code(&ClientSuite));
        assert_eq!(alice.differs(&mut ours).unwrap().unread, Unread::Nothing);
        assert!(ours.record.is_empty());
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
