//! The invitation with doubles, against RFC 0001, §7.2. The fixed vectors are in
//! `sigylowire-crypto`.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use sigylowire_core::SlotDay;
use zeroize::Zeroizing;

use super::{
    Cancellation, CardRefusal, Found, InvalidExpiry, Invitation, IssuedInvitation, MalformedCard,
    MalformedInvitation, Mode, NewScan, Preparation, PrepareError, ReceivedInvitation,
    RefusedInvitation, RefusedOffer, RefusedReply, Replier, ReplyCard, SafetyCode, Scanned, Source,
    fakes::{
        Call, DiskFull, FakeDisk, FakeSchedule, Saved, auth_hash, card_checksum, card_digest,
        flow_secret, in_person_secret, invitation_checksum, safety_bytes,
    },
};
use crate::application::session::{
    AuthHash, CorruptRecord, Envelope, InvitationKeys, Record, ReplierKeys, SuiteFailure,
    TranscriptHash,
    fakes::{FakeRng, FakeSuite, Key, dh_public, kem_public},
};

const TODAY: u32 = 100;
/// The latest allowed. `D0` is then the day before the issue.
const EXPIRY: u32 = TODAY + 29;
const FIRST_DAY: u32 = TODAY - 1;
const MODES: [(Mode, u8); 2] = [(Mode::Remote, 0), (Mode::InPerson, 1)];
/// The 24 ASCII bytes of SW-147.
const MARKER: &[u8] = b"SigyloWire/1/invite-used";

fn day(number: u32) -> SlotDay {
    SlotDay::new(number)
}

fn record(bytes: &[u8]) -> Record {
    Record::new(Zeroizing::new(bytes.into()))
}

fn flipped(bytes: &[u8], bit: usize) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[bit / 8] ^= 1 << (bit % 8);
    bytes
}

/// An invitation by the table of §7.2, with a valid checksum whatever it says.
fn code(version: u8, flags: u8, expiry: u32, inv: &Key, auth: &Key) -> Vec<u8> {
    with_checksum(&[&[version, flags][..], &expiry.to_be_bytes(), inv, auth].concat())
}

fn with_checksum(head: &[u8]) -> Vec<u8> {
    [head, &invitation_checksum(head)].concat()
}

/// A card by the table of §7.2, with a valid checksum whatever it says.
fn card_code(version: u8, conf: &Key, digest: &Key, auth: &Key) -> Vec<u8> {
    let head = [&[version][..], conf, digest].concat();
    [&head[..], &card_checksum(&head, auth)].concat()
}

/// An envelope with these keys of the replier. Nobody has authenticated it.
fn envelope(step: u32, identity: &Key, ephemeral: &Key) -> Envelope {
    let mut bytes = vec![0; 5_840];
    bytes[..8].copy_from_slice(&[&[1, 1, 0, 0][..], &step.to_be_bytes()].concat());
    bytes[80..144].copy_from_slice(&[*identity, *ephemeral].concat());
    Envelope::parse(&bytes).unwrap()
}

/// The invitation that was drawn first from this generator, worked out by hand.
struct Drawn {
    inv: Key,
    offer: Vec<u8>,
}

impl Drawn {
    fn from(rng: &FakeRng) -> Self {
        let draw = |index: usize| -> Key { rng.draws[index][..].try_into().unwrap() };
        let kem = kem_public(&rng.draws[4][..].try_into().unwrap());
        let (identity, prekey) = (dh_public(&draw(2)), dh_public(&draw(3)));
        let offer = [&draw(1)[..], &[1, 1, 0, 0], &identity, &prekey, &kem].concat();
        Self { inv: draw(0), offer }
    }

    fn auth(&self, flags: u8, expiry: u32) -> Key {
        let ra = self.offer[..32].try_into().unwrap();
        auth_hash([1, flags], expiry, &ra, &self.offer[32..])
    }

    fn code(&self, flags: u8) -> Vec<u8> {
        code(1, flags, EXPIRY, &self.inv, &self.auth(flags, EXPIRY))
    }
}

/// Alice, with an invitation issued today.
struct Alice {
    suite: FakeSchedule,
    disk: FakeDisk,
    issued: IssuedInvitation,
    drawn: Drawn,
}

fn alice_with(mode: Mode, seed: u64) -> Alice {
    let (suite, mut disk, mut rng) =
        (FakeSchedule::default(), FakeDisk::default(), FakeRng::new(seed));
    let new = IssuedInvitation::issue(&suite, mode, day(EXPIRY), day(TODAY), &mut rng);
    let Ok(new) = new else { panic!("an invitation with a valid expiry day was not issued") };
    let issued = new.commit(&mut disk).unwrap();
    suite.take_calls();
    Alice { suite, disk, issued, drawn: Drawn::from(&rng) }
}

fn alice(mode: Mode) -> Alice {
    alice_with(mode, 1)
}

impl Alice {
    fn code(&self) -> Vec<u8> {
        self.issued.invitation().encode(&self.suite).to_vec()
    }

    fn auth(&self) -> Key {
        self.drawn.auth(1, EXPIRY)
    }

    /// Scans a card that is neither refused nor the second one, and saves it.
    fn scan(mut self, card: &[u8]) -> Self {
        let scan = first(self.issued.scan(&self.suite, card, Source::Camera).unwrap());
        self.issued = scan.commit(&mut self.disk).unwrap();
        self
    }

    /// Checks that a card is refused for this reason and that nothing changed.
    fn refuses(mut self, card: &[u8], source: Source, cause: CardRefusal) -> Self {
        let (before, disk) = (self.issued.export(), self.disk.clone());
        let Err(refused) = self.issued.scan(&self.suite, card, source) else {
            panic!("accepted a card, expected: {cause:?}")
        };
        assert_eq!(refused.cause, cause);
        assert!(refused.invitation.export().as_bytes() == before.as_bytes());
        assert!(self.disk == disk, "a refused card wrote to the store");
        self.issued = refused.invitation;
        self
    }
}

fn first(scanned: Scanned) -> NewScan {
    match scanned {
        Scanned::First(scan) => scan,
        Scanned::Same(_) => panic!("the first card taken for one already scanned"),
        Scanned::Different(_) => panic!("the first card taken for a different one"),
    }
}

fn different(scanned: Scanned) -> Cancellation {
    match scanned {
        Scanned::Different(cancellation) => cancellation,
        Scanned::First(_) => panic!("a different card taken for the first one"),
        Scanned::Same(_) => panic!("a different card taken for the same one"),
    }
}

/// Bruno, with his keys saved.
struct Bruno {
    suite: FakeSchedule,
    disk: FakeDisk,
    replier: Replier,
    identity: Key,
    ephemeral: Key,
    /// Only in person.
    conf: Option<Key>,
}

fn open(code: &[u8], source: Source, today: u32) -> Result<ReceivedInvitation, RefusedInvitation> {
    ReceivedInvitation::open(&FakeSchedule::default(), code, source, day(today))
}

/// Bruno scans a code, with what his store already knows.
fn scanned_with(
    code: &[u8],
    suite: &FakeSchedule,
    disk: &mut FakeDisk,
    rng: &mut FakeRng,
) -> Result<Preparation, PrepareError<DiskFull>> {
    let Ok(opened) = open(code, Source::Camera, TODAY) else {
        panic!("a valid invitation was refused")
    };
    opened.prepare(suite, disk, rng)
}

/// The keys that are saved after a scan, new or not.
fn ready(scanned: Result<Preparation, PrepareError<DiskFull>>) -> Replier {
    match scanned {
        Ok(Preparation::Ready(replier)) => replier,
        Ok(Preparation::Answered) => panic!("an open invitation taken for an answered one"),
        Err(error) => panic!("an invitation was not prepared: {error:?}"),
    }
}

fn bruno_with(code: &[u8], seed: u64) -> Bruno {
    let (suite, mut disk, mut rng) =
        (FakeSchedule::default(), FakeDisk::default(), FakeRng::new(seed));
    let replier = ready(scanned_with(code, &suite, &mut disk, &mut rng));
    suite.take_calls();
    let draws: Vec<Key> = rng.draws.iter().map(|draw| draw[..].try_into().unwrap()).collect();
    let (identity, ephemeral) = (dh_public(&draws[0]), dh_public(&draws[1]));
    Bruno { suite, disk, replier, identity, ephemeral, conf: draws.get(2).copied() }
}

fn bruno(code: &[u8]) -> Bruno {
    bruno_with(code, 100)
}

impl Bruno {
    fn card(&self) -> Vec<u8> {
        self.replier.card(&self.suite).unwrap().to_vec()
    }

    fn reply(&self) -> Envelope {
        envelope(0, &self.identity, &self.ephemeral)
    }

    fn verify(&self, message: &[u8]) -> Result<Found, RefusedOffer> {
        self.replier.verify(&self.suite, message, day(TODAY))
    }

    /// Checks that a message is refused for this reason. Returns what it cost.
    fn refuses(&self, message: &[u8], cause: RefusedOffer) -> Vec<Call> {
        self.suite.take_calls();
        assert_eq!(self.verify(message).err(), Some(cause));
        self.suite.take_calls()
    }

    /// The block and `ra` of an accepted offer, as they came.
    fn accepts(&self, message: &[u8]) {
        let Ok(Found::Block { block, random }) = self.verify(message) else {
            panic!("the block of the invitation was not accepted")
        };
        assert_eq!(random.as_bytes()[..], message[..32]);
        assert!(block.block.encode()[..] == message[32..]);
    }
}

/// SW-130, SW-139: the table of §7.2.
#[test]
fn an_issued_invitation_shows_the_fields_of_the_table() {
    for (mode, flags) in MODES {
        let alice = alice(mode);
        assert_eq!(alice.code(), alice.drawn.code(flags));
        let shown = alice.issued.invitation();
        assert_eq!((shown.mode(), shown.expiry()), (mode, day(EXPIRY)));
        assert_eq!(shown.first_day(), day(FIRST_DAY));
    }
}

#[test]
fn an_invitation_survives_a_round_trip() {
    let suite = FakeSchedule::default();
    for (mode, flags) in MODES {
        let bytes = code(1, flags, 0x0102_0304, &[0xb1; 32], &[0xb2; 32]);
        let read = Invitation::parse(&suite, &bytes).unwrap();
        assert_eq!((read.mode(), read.expiry()), (mode, day(0x0102_0304)));
        assert_eq!(read.first_day(), day(0x0102_0304 - 30));
        assert_eq!(read.encode(&suite)[..], bytes);
    }
}

#[test]
fn a_card_survives_a_round_trip() {
    let (suite, auth) = (FakeSchedule::default(), AuthHash::new([0xb2; 32]));
    let bytes = card_code(1, &[0xc1; 32], &[0xc2; 32], auth.as_bytes());
    let read = ReplyCard::parse(&suite, &bytes, &auth).unwrap();
    assert_eq!(read.encode(&suite, &auth)[..], bytes);
}

/// The order of the draws is part of the contract: `inv`, `ra`, keys of the block.
#[test]
fn issuing_draws_the_secret_the_random_and_then_the_keys_of_the_block() {
    let (suite, mut rng) = (FakeSchedule::default(), FakeRng::new(1));
    let new = IssuedInvitation::issue(&suite, Mode::Remote, day(EXPIRY), day(TODAY), &mut rng);
    let issued = new.unwrap_or_else(|_| panic!("not issued")).commit(&mut FakeDisk::default());
    assert_eq!(rng.sizes_from(0), [32, 32, 32, 32, 64]);
    let drawn = Drawn::from(&rng);
    let issued = issued.unwrap();
    assert!(issued.offer()[..] == drawn.offer);
    assert_eq!(issued.invitation().encode(&suite)[..], drawn.code(0));
}

/// SW-130.
#[test]
fn an_invitation_is_issued_only_with_an_expiry_day_from_today_to_29_days_later() {
    let issue = |today, expiry| {
        let (suite, mut rng) = (FakeSchedule::default(), FakeRng::new(1));
        IssuedInvitation::issue(&suite, Mode::Remote, day(expiry), day(today), &mut rng).err()
    };
    for expiry in [TODAY, TODAY + 1, TODAY + 29] {
        assert_eq!(issue(TODAY, expiry), None, "expiry {expiry}");
    }
    for expiry in [0, TODAY - 1, TODAY + 30, u32::MAX] {
        assert_eq!(issue(TODAY, expiry), Some(InvalidExpiry), "expiry {expiry}");
    }
    // The first days of the calendar and the last ones.
    assert_eq!([issue(5, 29), issue(0, 29), issue(0, 30)], [Some(InvalidExpiry); 3]);
    assert_eq!([issue(5, 30), issue(5, 34), issue(1, 30)], [None; 3]);
    assert_eq!([issue(u32::MAX, u32::MAX), issue(u32::MAX - 29, u32::MAX)], [None; 2]);
    assert_eq!(issue(u32::MAX - 30, u32::MAX), Some(InvalidExpiry));
}

/// SW-131.
#[test]
fn the_offer_is_the_same_every_time_and_after_a_restart() {
    let alice = alice(Mode::Remote);
    assert!(alice.issued.offer()[..] == alice.drawn.offer);
    assert!(alice.issued.offer() == alice.issued.offer());
    let saved = record(alice.disk.record.as_ref().unwrap());
    let read = IssuedInvitation::import(&saved).unwrap();
    assert!(read.offer()[..] == alice.drawn.offer);
}

/// SW-131.
#[test]
fn two_invitations_have_no_key_and_no_random_in_common() {
    let (suite, mut rng) = (FakeSchedule::default(), FakeRng::new(1));
    let mut pieces = Vec::new();
    for _ in 0..2 {
        let new = IssuedInvitation::issue(&suite, Mode::Remote, day(EXPIRY), day(TODAY), &mut rng);
        let new = new.unwrap_or_else(|_| panic!("not issued"));
        let issued = new.commit(&mut FakeDisk::default()).unwrap();
        let (code, offer) = (issued.invitation().encode(&suite), issued.offer());
        // `inv`, `auth_hash`, `ra`, `IK_A`, `PK_A`, the start of `ek_A`.
        pieces.extend([&code[6..38], &code[38..70]].map(<[u8]>::to_vec));
        let fields = [0, 36, 68, 100].map(|at| offer[at..at + 32].to_vec());
        pieces.extend(fields);
    }
    let count = pieces.len();
    pieces.sort();
    pieces.dedup();
    assert_eq!(pieces.len(), count);
}

/// SW-130: `D0` falls a day before the issue, a margin for the clocks.
#[test]
fn an_invitation_opens_from_its_first_day_to_its_expiry_day() {
    for (mode, _) in MODES {
        let code = alice(mode).code();
        for today in [FIRST_DAY, TODAY, EXPIRY] {
            let opened = open(&code, Source::Camera, today);
            assert_eq!(opened.map(|opened| opened.mode()).ok(), Some(mode), "day {today}");
        }
    }
}

/// SW-139.
#[test]
fn a_remote_invitation_opens_from_any_source() {
    let code = alice(Mode::Remote).code();
    for source in [Source::Camera, Source::Other] {
        assert!(open(&code, source, TODAY).is_ok(), "{source:?}");
    }
}

/// SW-140. The order of the draws is part of the contract: `IK_B`, `EK_B`, `conf`.
#[test]
fn the_replier_draws_its_keys_and_a_card_secret_only_in_person() {
    for (mode, draws) in [(Mode::Remote, 2), (Mode::InPerson, 3)] {
        let mut rng = FakeRng::new(100);
        let (suite, mut disk) = (FakeSchedule::default(), FakeDisk::default());
        ready(scanned_with(&alice(mode).code(), &suite, &mut disk, &mut rng));
        assert_eq!(rng.sizes_from(0), vec![32; draws], "{mode:?}");
    }
}

/// SW-140: the table of §7.2.
#[test]
fn a_card_shows_the_fields_of_the_table() {
    let alice = alice(Mode::InPerson);
    let bruno = bruno(&alice.code());
    let digest = card_digest(&bruno.identity, &bruno.ephemeral);
    assert_eq!(bruno.card(), card_code(1, &bruno.conf.unwrap(), &digest, &alice.auth()));
}

/// SW-140: from the store, so after a restart too. In both modes the keys are the
/// saved ones.
#[test]
fn a_second_scan_finds_the_same_keys_and_draws_nothing() {
    for (mode, _) in MODES {
        let code = alice(mode).code();
        let mut bruno = bruno(&code);
        let mut rng = FakeRng::new(200);
        for _ in 0..2 {
            // A new suite and a new generator: only the store is left.
            let suite = FakeSchedule::default();
            let again = ready(scanned_with(&code, &suite, &mut bruno.disk, &mut rng));
            assert!(again.export().as_bytes() == bruno.replier.export().as_bytes());
            let cards = [&again, &bruno.replier].map(|replier| replier.card(&bruno.suite));
            let cards = cards.map(|card| card.map(|card| card.to_vec()));
            assert_eq!(cards[0], cards[1]);
            assert_eq!(cards[0].is_some(), mode == Mode::InPerson);
        }
        assert_eq!(rng.sizes_from(0), []);
        assert_eq!(bruno.disk.commits, [Saved::Prepared]);
    }
}

/// SW-140: keys and `conf` are for one invitation only.
#[test]
fn two_invitations_are_prepared_independently() {
    let codes = [1, 2].map(|seed| alice_with(Mode::InPerson, seed).code());
    let (suite, mut disk, mut rng) =
        (FakeSchedule::default(), FakeDisk::default(), FakeRng::new(100));
    let cards = codes.clone().map(|code| {
        ready(scanned_with(&code, &suite, &mut disk, &mut rng)).card(&suite).unwrap().to_vec()
    });
    assert_eq!(rng.sizes_from(0), [32; 6]);
    assert_ne!(cards[0][1..33], cards[1][1..33], "the same `conf`");
    assert_ne!(cards[0][33..65], cards[1][33..65], "the same keys");
    for (code, card) in codes.iter().zip(cards) {
        let again = ready(scanned_with(code, &suite, &mut disk, &mut rng));
        assert_eq!(again.card(&suite).unwrap()[..], card);
    }
}

#[test]
fn a_remote_invitation_has_no_card() {
    let bruno = bruno(&alice(Mode::Remote).code());
    assert!(bruno.replier.card(&bruno.suite).is_none());
}

/// SW-140.
#[test]
fn the_same_card_is_shown_every_time_and_after_a_restart() {
    let bruno = bruno(&alice(Mode::InPerson).code());
    let card = bruno.card();
    assert_eq!(bruno.card(), card);
    assert_eq!(bruno.disk.commits, [Saved::Prepared]);
    let read = Replier::import(&record(bruno.disk.record.as_ref().unwrap())).unwrap();
    assert_eq!(read.card(&bruno.suite).unwrap()[..], card);
}

/// SW-141, and the `oob_secret` of §7.2 for the two modes.
#[test]
fn in_person_both_sides_get_a_secret_that_depends_on_the_card() {
    let alice = alice(Mode::InPerson);
    let bruno = bruno(&alice.code());
    let expected = in_person_secret(&alice.drawn.inv, &bruno.conf.unwrap());
    assert_eq!(*bruno.replier.secret(&bruno.suite).as_bytes(), expected);
    let alice = alice.scan(&bruno.card());
    assert_eq!(alice.disk.commits, [Saved::Issued, Saved::CardScanned]);
    let secret = alice.issued.secret_for(&alice.suite, &bruno.reply()).unwrap();
    assert_eq!(*secret.as_bytes(), expected);
}

#[test]
fn a_remote_secret_is_the_one_of_the_invitation_on_both_sides() {
    let alice = alice(Mode::Remote);
    let bruno = bruno(&alice.code());
    let secret = alice.issued.secret_for(&alice.suite, &bruno.reply()).unwrap();
    assert_eq!(*secret.as_bytes(), alice.drawn.inv);
    assert_eq!(*bruno.replier.secret(&bruno.suite).as_bytes(), alice.drawn.inv);
}

/// SW-141: the card survives a restart of the inviter.
#[test]
fn after_a_restart_the_scanned_card_still_admits_its_reply() {
    let alice = alice(Mode::InPerson);
    let bruno = bruno(&alice.code());
    let alice = alice.scan(&bruno.card());
    let saved = record(alice.disk.record.as_ref().unwrap());
    let read = IssuedInvitation::import(&saved).unwrap();
    let secret = read.secret_for(&alice.suite, &bruno.reply()).unwrap();
    assert_eq!(secret.as_bytes(), bruno.replier.secret(&bruno.suite).as_bytes());
}

/// SW-141.
#[test]
fn the_same_card_scanned_again_changes_nothing() {
    let alice = alice(Mode::InPerson);
    let bruno = bruno(&alice.code());
    let mut alice = alice.scan(&bruno.card());
    let (before, disk) = (alice.issued.export(), alice.disk.clone());
    for _ in 0..2 {
        let scanned = alice.issued.scan(&alice.suite, &bruno.card(), Source::Camera).unwrap();
        let Scanned::Same(issued) = scanned else { panic!("the same card taken for another") };
        alice.issued = issued;
    }
    assert!(alice.issued.export().as_bytes() == before.as_bytes());
    assert!(alice.disk == disk);
    assert!(alice.issued.secret_for(&alice.suite, &bruno.reply()).is_ok());
}

/// SW-141: the private keys, `inv` and `conf` go.
#[test]
fn a_cancellation_leaves_only_the_secret_of_the_flows_and_the_expiry_day() {
    let alice = alice(Mode::InPerson);
    let (genuine, other) = (bruno(&alice.code()), bruno_with(&alice.code(), 200));
    let mut alice = alice.scan(&genuine.card());
    let scanned = alice.issued.scan(&alice.suite, &other.card(), Source::Camera).unwrap();
    different(scanned).commit(&mut alice.disk).unwrap();
    assert_eq!(alice.disk.record, None);
    assert_eq!(alice.disk.remains, Some((flow_secret(&alice.drawn.inv), EXPIRY)));
    assert_eq!(alice.disk.commits.last(), Some(&Saved::Cancelled));
}

/// SW-130.
#[test]
fn the_block_of_the_invitation_is_accepted_from_the_first_day_to_the_expiry_day() {
    for (mode, _) in MODES {
        let alice = alice(mode);
        let bruno = bruno(&alice.code());
        bruno.accepts(&alice.issued.offer()[..]);
        for today in [FIRST_DAY, EXPIRY] {
            let found = bruno.replier.verify(&bruno.suite, &alice.drawn.offer, day(today));
            assert!(matches!(found, Ok(Found::Block { .. })), "day {today}");
        }
    }
}

/// The handshake binds the `auth_hash` that was verified (SW-136).
#[test]
fn a_verified_block_carries_the_auth_hash_of_the_invitation() {
    let alice = alice(Mode::InPerson);
    let Ok(Found::Block { block, .. }) = bruno(&alice.code()).verify(&alice.drawn.offer) else {
        panic!("the block of the invitation was not accepted")
    };
    assert_eq!(block.auth, AuthHash::new(alice.auth()));
}

/// SW-147, SW-148.
#[test]
fn the_marker_is_a_notice_and_the_block_is_still_accepted_afterwards() {
    let alice = alice(Mode::Remote);
    let bruno = bruno(&alice.code());
    let before = bruno.replier.export();
    assert!(matches!(bruno.verify(MARKER), Ok(Found::Used)));
    assert!(bruno.replier.export().as_bytes() == before.as_bytes());
    bruno.accepts(&alice.drawn.offer);
}

/// SW-132.
#[test]
fn an_invitation_is_over_only_after_the_day_that_follows_the_expiry_day() {
    let issued = alice(Mode::Remote).issued;
    let over = [TODAY, EXPIRY, EXPIRY + 1, EXPIRY + 2, u32::MAX].map(|at| issued.is_over(day(at)));
    assert_eq!(over, [false, false, false, true, true]);
}

/// One state has one form.
#[test]
fn every_saved_state_survives_a_round_trip() {
    for (issued, _) in inviter_records() {
        let read = IssuedInvitation::import(&record(&issued)).unwrap();
        assert!(read.export().as_bytes() == issued);
    }
    for (mode, _) in MODES {
        let bruno = bruno(&alice(mode).code());
        let bytes = bruno.disk.record.unwrap();
        assert!(bruno.replier.export().as_bytes() == bytes);
        assert!(Replier::import(&record(&bytes)).unwrap().export().as_bytes() == bytes);
    }
}

/// Every state of an inviter: remote, in person before the card and after it.
fn inviter_records() -> [(Vec<u8>, &'static str); 3] {
    let in_person = alice(Mode::InPerson);
    let before = in_person.disk.record.clone().unwrap();
    let scanned = {
        let card = bruno(&in_person.code()).card();
        in_person.scan(&card)
    };
    [
        (alice(Mode::Remote).disk.record.unwrap(), "remote"),
        (before, "without a card"),
        (scanned.disk.record.unwrap(), "with a card"),
    ]
}

/// SW-133: the arithmetic is tested where it lives.
#[test]
fn both_sides_of_one_transcript_read_the_same_code() {
    let suite = FakeSchedule::default();
    let of = |th: Key| SafetyCode::of(&suite, &TranscriptHash::new(th));
    let code = of([7; 32]).unwrap();
    assert_eq!(code, SafetyCode::from_bytes(&safety_bytes(&[7; 32])));
    assert_eq!(of([7; 32]).unwrap(), code);
    assert_ne!(of([8; 32]).unwrap(), code);
    let digits: String = code.digits().iter().map(|digit| char::from(b'0' + digit)).collect();
    assert_eq!(code.to_string().replace(' ', ""), digits);
}

mod adversary {
    use super::*;

    fn refused(code: &[u8]) {
        let outcome = Invitation::parse(&FakeSchedule::default(), code);
        assert_eq!(outcome.err(), Some(MalformedInvitation));
        assert_eq!(open(code, Source::Camera, TODAY).err(), Some(RefusedInvitation::Malformed));
    }

    /// The honest inputs that the forged ones differ from: without them a parser
    /// that refuses everything would pass.
    fn honest(mode: Mode) -> (Alice, Bruno) {
        let alice = alice(mode);
        let bruno = bruno(&alice.code());
        bruno.accepts(&alice.drawn.offer);
        (alice, bruno)
    }

    /// SW-130.
    #[test]
    fn every_bit_of_an_invitation_matters() {
        for (mode, _) in MODES {
            let code = alice(mode).code();
            assert!(open(&code, Source::Camera, TODAY).is_ok());
            assert_eq!(code.len(), 74);
            for bit in 0..74 * 8 {
                refused(&flipped(&code, bit));
            }
        }
    }

    /// SW-139.
    #[test]
    fn of_256_flags_with_a_valid_checksum_only_two_are_accepted() {
        let suite = FakeSchedule::default();
        for flags in 0..=0xff {
            let code = code(1, flags, EXPIRY, &[1; 32], &[2; 32]);
            let mode = Invitation::parse(&suite, &code).map(|read| read.mode());
            match flags {
                0 => assert_eq!(mode, Ok(Mode::Remote)),
                1 => assert_eq!(mode, Ok(Mode::InPerson)),
                _ => refused(&code),
            }
        }
    }

    /// SW-139.
    #[test]
    fn of_256_versions_with_a_valid_checksum_only_one_is_accepted() {
        for version in 0..=0xff {
            let code = code(version, 1, EXPIRY, &[1; 32], &[2; 32]);
            if version == 1 {
                assert!(open(&code, Source::Camera, TODAY).is_ok());
            } else {
                refused(&code);
            }
        }
    }

    /// Trap A01: the length is judged before anything is computed.
    #[test]
    fn a_code_of_another_length_is_refused_before_any_work() {
        let (alice, bruno) = honest(Mode::InPerson);
        let (code, card) = (alice.code(), bruno.card());
        let auth = AuthHash::new(alice.auth());
        assert!(ReplyCard::parse(&bruno.suite, &card, &auth).is_ok());
        let long = |bytes: &[u8]| [bytes, &vec![0; 1 << 20]].concat();
        let (code, card) = (long(&code), long(&card));
        bruno.suite.take_calls();
        for len in (0..200).chain([1 << 16, 1 << 20]) {
            if len != 74 {
                let read = Invitation::parse(&bruno.suite, &code[..len]);
                assert_eq!(read.err(), Some(MalformedInvitation), "{len} bytes");
            }
            if len != 69 {
                let read = ReplyCard::parse(&bruno.suite, &card[..len], &auth);
                assert_eq!(read.err(), Some(MalformedCard), "{len} bytes");
            }
        }
        assert_eq!(bruno.suite.take_calls(), []);
    }

    /// SW-130: checked before `D0` is computed.
    #[test]
    fn an_expiry_day_at_the_ends_of_the_calendar_neither_passes_nor_overflows() {
        let code = |expiry| code(1, 0, expiry, &[1; 32], &[2; 32]);
        for expiry in [0, 1, 29] {
            refused(&code(expiry));
        }
        let suite = FakeSchedule::default();
        for (expiry, first) in [(30, 0), (u32::MAX, u32::MAX - 30)] {
            let read = Invitation::parse(&suite, &code(expiry)).unwrap();
            assert_eq!((read.expiry(), read.first_day()), (day(expiry), day(first)));
            for (today, inside) in
                [(0, first == 0), (first, true), (expiry, true), (u32::MAX, expiry == u32::MAX)]
            {
                let opened = open(&code(expiry), Source::Other, today);
                assert_eq!(opened.is_ok(), inside, "expiry {expiry}, day {today}");
            }
        }
    }

    /// SW-130.
    #[test]
    fn one_day_outside_the_window_nothing_is_opened_and_nothing_is_verified() {
        let (alice, bruno) = honest(Mode::Remote);
        bruno.suite.take_calls();
        for today in [0, FIRST_DAY - 1, EXPIRY + 1, u32::MAX] {
            let opened = open(&alice.code(), Source::Camera, today);
            assert_eq!(opened.err(), Some(RefusedInvitation::OutOfDays), "day {today}");
            for message in [&alice.drawn.offer[..], MARKER, &[]] {
                let found = bruno.replier.verify(&bruno.suite, message, day(today));
                assert_eq!(found.err(), Some(RefusedOffer::OutOfDays), "day {today}");
            }
        }
        assert_eq!(bruno.suite.take_calls(), []);
    }

    /// SW-139.
    #[test]
    fn an_in_person_invitation_is_taken_only_from_the_camera() {
        let code = alice(Mode::InPerson).code();
        assert!(open(&code, Source::Camera, TODAY).is_ok());
        let opened = open(&code, Source::Other, TODAY);
        assert_eq!(opened.err(), Some(RefusedInvitation::NotFromCamera));
    }

    /// SW-050, SW-130.
    #[test]
    fn every_bit_of_the_random_and_of_the_block_matters() {
        let (alice, bruno) = honest(Mode::InPerson);
        assert_eq!(alice.drawn.offer.len(), 1_668);
        for bit in 0..1_668 * 8 {
            let forged = flipped(&alice.drawn.offer, bit);
            let calls = bruno.refuses(&forged, RefusedOffer::NotAuthentic);
            assert_eq!(calls, [Call::AuthHash], "bit {bit}");
        }
    }

    /// SW-130, SW-139: `auth_hash` covers what the code says about itself.
    #[test]
    fn an_invitation_with_other_flags_or_another_expiry_day_does_not_match_its_block() {
        for (mode, flags) in MODES {
            let (alice, _) = honest(mode);
            let (inv, auth) = (alice.drawn.inv, alice.drawn.auth(flags, EXPIRY));
            let mut forged = vec![code(1, 1 - flags, EXPIRY, &inv, &auth)];
            // Every bit that leaves today inside the window, and the days next to it.
            let near = (0..32).map(|bit| EXPIRY ^ 1 << bit).chain([EXPIRY - 1, EXPIRY + 1]);
            let near = near.filter(|expiry| (TODAY..=TODAY + 30).contains(expiry));
            forged.extend(near.map(|expiry| code(1, flags, expiry, &inv, &auth)));
            assert!(forged.len() > 3);
            for forged in forged {
                let bruno = bruno(&forged);
                bruno.refuses(&alice.drawn.offer, RefusedOffer::NotAuthentic);
            }
        }
    }

    /// SW-131.
    #[test]
    fn the_block_of_another_invitation_is_refused_with_either_random() {
        let (alice, bruno) = honest(Mode::InPerson);
        let other = alice_with(Mode::InPerson, 2).drawn.offer;
        let mixed = [&alice.drawn.offer[..32], &other[32..]].concat();
        let crossed = [&other[..32], &alice.drawn.offer[32..]].concat();
        for forged in [other, mixed, crossed] {
            bruno.refuses(&forged, RefusedOffer::NotAuthentic);
        }
    }

    /// SW-130, SW-147: decided by length, before any hash.
    #[test]
    fn an_offer_of_another_length_is_refused_before_any_work() {
        let (alice, bruno) = honest(Mode::Remote);
        let long = [&alice.drawn.offer[..], &alice.drawn.offer].concat();
        for len in (0..100).chain([1_567, 1_568, 1_636, 1_667, 1_669, 3_336]) {
            let calls = bruno.refuses(&long[..len], RefusedOffer::Malformed);
            assert_eq!(calls, [], "{len} bytes");
        }
    }

    /// SW-147.
    #[test]
    fn a_marker_with_another_bit_or_length_is_no_marker() {
        let (_, bruno) = honest(Mode::Remote);
        assert!(matches!(bruno.verify(MARKER), Ok(Found::Used)));
        for bit in 0..24 * 8 {
            assert_eq!(bruno.refuses(&flipped(MARKER, bit), RefusedOffer::Malformed), []);
        }
        for forged in [&MARKER[..23], &[MARKER, &[0]].concat(), &[MARKER, MARKER].concat()] {
            assert_eq!(bruno.refuses(forged, RefusedOffer::Malformed), []);
        }
    }

    /// SW-147: the length decides, not how the message begins.
    #[test]
    fn a_random_that_begins_with_the_marker_is_read_as_a_block() {
        let mut offer = alice(Mode::Remote).drawn.offer;
        offer[..24].copy_from_slice(MARKER);
        let auth = auth_hash([1, 0], EXPIRY, &offer[..32].try_into().unwrap(), &offer[32..]);
        bruno(&code(1, 0, EXPIRY, &[1; 32], &auth)).accepts(&offer);
    }

    /// SW-130: no field is used before `auth_hash` matches. A block that is not one
    /// is told apart only after that.
    #[test]
    fn a_malformed_block_is_judged_only_once_it_is_authentic() {
        let (alice, bruno_of_alice) = honest(Mode::Remote);
        let mut offer = alice.drawn.offer.clone();
        offer[32] = 2;
        bruno_of_alice.refuses(&offer, RefusedOffer::NotAuthentic);
        let auth = auth_hash([1, 0], EXPIRY, &offer[..32].try_into().unwrap(), &offer[32..]);
        let bruno = bruno(&code(1, 0, EXPIRY, &[1; 32], &auth));
        assert_eq!(bruno.refuses(&offer, RefusedOffer::Malformed), [Call::AuthHash]);
    }

    /// SW-141.
    #[test]
    fn every_bit_of_a_card_matters_and_a_refused_card_changes_nothing() {
        let (mut alice, bruno) = honest(Mode::InPerson);
        let card = bruno.card();
        assert_eq!(card.len(), 69);
        for bit in 0..69 * 8 {
            alice = alice.refuses(&flipped(&card, bit), Source::Camera, CardRefusal::Malformed);
        }
        let alice = alice.scan(&card);
        assert!(alice.issued.secret_for(&alice.suite, &bruno.reply()).is_ok());
    }

    /// SW-141.
    #[test]
    fn a_card_of_another_version_or_length_is_refused_and_the_genuine_one_then_accepted() {
        let (mut alice, bruno) = honest(Mode::InPerson);
        let card = bruno.card();
        let digest = card_digest(&bruno.identity, &bruno.ephemeral);
        let of_version = |version| {
            card_code(version, &bruno.conf.unwrap(), &digest, &alice.drawn.auth(1, EXPIRY))
        };
        assert_eq!(of_version(1), card);
        let versions: Vec<_> = [0, 2, 0x81, 0xff].map(of_version).into();
        let long = [&card[..], &card].concat();
        let lengths = [0, 1, 65, 68, 70, 74, 138].map(|len| long[..len].to_vec());
        for forged in versions.into_iter().chain(lengths) {
            alice = alice.refuses(&forged, Source::Camera, CardRefusal::Malformed);
        }
        let _ = alice.scan(&card);
    }

    /// SW-141: its checksum covers the `auth_hash` of its own invitation.
    #[test]
    fn the_card_of_another_invitation_is_refused_and_does_not_cancel() {
        let (alice, genuine) = honest(Mode::InPerson);
        let other = bruno(&alice_with(Mode::InPerson, 2).code()).card();
        let alice = alice.refuses(&other, Source::Camera, CardRefusal::Malformed);
        let alice = alice.scan(&genuine.card());
        let alice = alice.refuses(&other, Source::Camera, CardRefusal::Malformed);
        assert!(alice.issued.secret_for(&alice.suite, &genuine.reply()).is_ok());
    }

    /// SW-139: also when the card is the right one, and after it was scanned.
    #[test]
    fn a_card_that_does_not_come_from_the_camera_is_refused() {
        let (alice, bruno) = honest(Mode::InPerson);
        let other = bruno_with(&alice.code(), 200).card();
        let alice = alice.refuses(&bruno.card(), Source::Other, CardRefusal::NotFromCamera);
        let alice = alice.scan(&bruno.card());
        let alice = alice.refuses(&bruno.card(), Source::Other, CardRefusal::NotFromCamera);
        // Or whoever sends a file could cancel the invitation.
        let _ = alice.refuses(&other, Source::Other, CardRefusal::NotFromCamera);
    }

    /// Whoever has a remote `inv` can make a card with a valid checksum.
    #[test]
    fn a_remote_invitation_refuses_every_card() {
        let (alice, _) = honest(Mode::Remote);
        let card = card_code(1, &[1; 32], &[2; 32], &alice.drawn.auth(0, EXPIRY));
        let alice = alice.refuses(&card, Source::Camera, CardRefusal::Remote);
        let _ = alice.refuses(&[], Source::Other, CardRefusal::Remote);
    }

    /// SW-141: the inviter cannot tell which card is the real one, in either order.
    /// A card is different even if only `conf` or only the hash is.
    #[test]
    fn a_different_valid_card_ends_the_invitation_in_either_order() {
        let auth = alice(Mode::InPerson).auth();
        let cards = [([1; 32], [2; 32]), ([3; 32], [2; 32]), ([1; 32], [4; 32])]
            .map(|(conf, digest)| card_code(1, &conf, &digest, &auth));
        for (first, second) in [(0, 1), (1, 0), (0, 2), (2, 0), (1, 2)] {
            let mut alice = alice(Mode::InPerson).scan(&cards[first]);
            let scanned = alice.issued.scan(&alice.suite, &cards[second], Source::Camera);
            different(scanned.unwrap()).commit(&mut alice.disk).unwrap();
            assert_eq!(alice.disk.record, None, "cards {first} and {second}");
        }
    }

    /// SW-141.
    #[test]
    fn before_a_card_no_reply_gets_a_secret() {
        let (alice, bruno) = honest(Mode::InPerson);
        let refusal = |issued: &IssuedInvitation| {
            issued.secret_for(&FakeSchedule::default(), &bruno.reply()).err()
        };
        assert_eq!(refusal(&alice.issued), Some(RefusedReply::NoCardYet));
        // Whatever the envelope is: the card comes first.
        let other = envelope(1, &bruno.identity, &bruno.ephemeral);
        let refused = alice.issued.secret_for(&alice.suite, &other).err();
        assert_eq!(refused, Some(RefusedReply::NoCardYet));
        // The process dies between the scan and the save: the store has no card.
        drop(first(alice.issued.scan(&alice.suite, &bruno.card(), Source::Camera).unwrap()));
        let saved = record(alice.disk.record.as_ref().unwrap());
        let read = IssuedInvitation::import(&saved).unwrap();
        assert_eq!(refusal(&read), Some(RefusedReply::NoCardYet));
    }

    /// Codes that are valid today, with the same `inv` and one other field changed.
    fn conflicting(code: &[u8]) -> [Vec<u8>; 3] {
        let mut mode = code[..70].to_vec();
        mode[1] ^= 1;
        let mut expiry = code[..70].to_vec();
        expiry[2..6].copy_from_slice(&(EXPIRY - 1).to_be_bytes());
        [mode, expiry, flipped(&code[..70], 69 * 8)].map(|head| with_checksum(&head))
    }

    /// SW-140. Whoever has `inv` can write such a code: it neither replaces the first
    /// one nor passes for it.
    #[test]
    fn a_known_secret_with_any_other_field_changed_conflicts_and_changes_nothing() {
        for (mode, _) in MODES {
            let alice = alice(mode);
            let code = alice.code();
            let mut bruno = bruno(&code);
            let (before, mut rng) = (bruno.disk.clone(), FakeRng::new(200));
            for forged in conflicting(&code) {
                let scanned = scanned_with(&forged, &bruno.suite, &mut bruno.disk, &mut rng);
                assert_eq!(scanned.err(), Some(PrepareError::Conflicting));
                assert!(bruno.disk == before, "a conflict wrote to the store");
            }
            let again = ready(scanned_with(&code, &bruno.suite, &mut bruno.disk, &mut rng));
            assert_eq!(rng.sizes_from(0), []);
            assert!(again.export().as_bytes() == bruno.replier.export().as_bytes());
            bruno.accepts(&alice.drawn.offer);
        }
    }

    /// SW-132: a single handshake per invitation, whatever is scanned again.
    #[test]
    fn an_answered_invitation_is_never_prepared_again() {
        for (mode, _) in MODES {
            let code = alice(mode).code();
            let mut bruno = bruno(&code);
            assert_eq!(bruno.disk.known.len(), 1, "the keys were not saved by `pinv`");
            bruno.disk.known.values_mut().for_each(|known| *known = None);
            let (before, mut rng) = (bruno.disk.clone(), FakeRng::new(200));
            // Its record no longer has the other fields: they cannot conflict.
            for code in conflicting(&code).into_iter().chain([code]) {
                let scanned = scanned_with(&code, &bruno.suite, &mut bruno.disk, &mut rng);
                assert!(matches!(scanned, Ok(Preparation::Answered)));
            }
            assert_eq!(rng.sizes_from(0), []);
            assert!(bruno.disk == before);
        }
    }

    /// SW-140: a second card would cancel the invitation at the inviter (SW-141).
    #[test]
    fn a_store_that_fails_or_a_corrupt_record_never_leads_to_a_new_card() {
        let code = alice(Mode::InPerson).code();
        let bruno = bruno(&code);
        let refused = |mut disk: FakeDisk| {
            let (before, mut rng) = (disk.clone(), FakeRng::new(200));
            let error = scanned_with(&code, &bruno.suite, &mut disk, &mut rng).err();
            assert_eq!(rng.sizes_from(0), [], "a refusal drew randomness");
            assert!(disk == before, "a refusal wrote to the store");
            error
        };
        let store = Some(PrepareError::Store(DiskFull));
        for disk in [FakeDisk::default(), bruno.disk.clone()] {
            assert_eq!(refused(FakeDisk { unreadable: true, ..disk }), store);
        }
        let saved = bruno.disk.record.clone().unwrap();
        for bytes in [&[][..], &saved[..saved.len() - 1], &flipped(&saved, 8)] {
            let mut disk = bruno.disk.clone();
            disk.known.values_mut().for_each(|known| *known = Some(bytes.to_vec()));
            assert_eq!(refused(disk), Some(PrepareError::Corrupt(CorruptRecord)));
        }
    }

    /// SW-141: both keys, each in its place. The refusal consumes nothing.
    #[test]
    fn a_reply_with_other_keys_than_those_of_the_card_gets_no_secret() {
        let (alice, bruno) = honest(Mode::InPerson);
        let alice = alice.scan(&bruno.card());
        let (identity, ephemeral) = (&bruno.identity, &bruno.ephemeral);
        for forged in [
            envelope(0, identity, &[9; 32]),
            envelope(0, &[9; 32], ephemeral),
            envelope(0, ephemeral, identity),
            envelope(0, identity, identity),
            envelope(0, &flipped(identity, 255).try_into().unwrap(), ephemeral),
            envelope(0, identity, &flipped(ephemeral, 255).try_into().unwrap()),
        ] {
            let refused = alice.issued.secret_for(&alice.suite, &forged).err();
            assert_eq!(refused, Some(RefusedReply::NotTheCard));
        }
        assert!(alice.issued.secret_for(&alice.suite, &bruno.reply()).is_ok());
    }

    /// In the other steps the same bytes are not the keys of the replier.
    #[test]
    fn an_envelope_of_another_step_is_no_reply() {
        let (alice, bruno) = honest(Mode::InPerson);
        let alice = alice.scan(&bruno.card());
        let (remote, _) = honest(Mode::Remote);
        for step in [1, 2, u32::MAX] {
            let forged = envelope(step, &bruno.identity, &bruno.ephemeral);
            for alice in [&alice, &remote] {
                let refused = alice.issued.secret_for(&alice.suite, &forged).err();
                assert_eq!(refused, Some(RefusedReply::NotAReply), "step {step}");
            }
        }
    }

    /// Trap D18: whoever has `inv` and the keys, but not `conf`.
    #[test]
    fn the_secret_in_person_is_not_the_one_of_the_invitation() {
        let (alice, bruno) = honest(Mode::InPerson);
        let alice = alice.scan(&bruno.card());
        let secret = alice.issued.secret_for(&alice.suite, &bruno.reply()).unwrap();
        assert_ne!(*secret.as_bytes(), alice.drawn.inv);
        assert_ne!(*secret.as_bytes(), bruno.conf.unwrap());
    }

    /// The error of the store is all that comes back: neither code nor card.
    #[test]
    fn an_invitation_or_a_card_that_is_not_saved_is_not_shown() {
        let suite = FakeSchedule::default();
        let mut full = FakeDisk { full: true, ..FakeDisk::default() };
        let mut rng = FakeRng::new(1);
        let new =
            IssuedInvitation::issue(&suite, Mode::InPerson, day(EXPIRY), day(TODAY), &mut rng);
        let new = new.unwrap_or_else(|_| panic!("not issued"));
        assert_eq!(new.commit(&mut full).err(), Some(DiskFull));
        let code = Drawn::from(&rng).code(1);
        let scanned = scanned_with(&code, &suite, &mut full, &mut FakeRng::new(100));
        assert_eq!(scanned.err(), Some(PrepareError::Store(DiskFull)));
        assert!(full == FakeDisk { full: true, ..FakeDisk::default() });
        // Nobody saw the lost keys: with room again, new ones are saved.
        full.full = false;
        ready(scanned_with(&code, &suite, &mut full, &mut FakeRng::new(200)));
        assert_eq!(full.commits, [Saved::Prepared]);
    }

    /// SW-141.
    #[test]
    fn a_first_card_that_is_not_saved_admits_no_reply_and_can_be_scanned_again() {
        let (mut alice, bruno) = honest(Mode::InPerson);
        let before = alice.issued.export();
        alice.disk.full = true;
        let scan = first(alice.issued.scan(&alice.suite, &bruno.card(), Source::Camera).unwrap());
        let Err(failed) = scan.commit(&mut alice.disk) else { panic!("saved on a full disk") };
        assert_eq!(failed.error, DiskFull);
        assert!(failed.invitation.export().as_bytes() == before.as_bytes());
        let refused = failed.invitation.secret_for(&alice.suite, &bruno.reply()).err();
        assert_eq!(refused, Some(RefusedReply::NoCardYet));
        alice.disk.full = false;
        alice.issued = failed.invitation;
        let alice = alice.scan(&bruno.card());
        assert!(alice.issued.secret_for(&alice.suite, &bruno.reply()).is_ok());
    }

    /// The caller has to try again: until it is saved, nothing was cancelled.
    #[test]
    fn a_cancellation_that_is_not_saved_leaves_the_invitation_with_its_first_card() {
        let (alice, bruno) = honest(Mode::InPerson);
        let other = bruno_with(&alice.code(), 200);
        let mut alice = alice.scan(&bruno.card());
        let (before, disk) = (alice.issued.export(), alice.disk.clone());
        alice.disk.full = true;
        let scanned = alice.issued.scan(&alice.suite, &other.card(), Source::Camera).unwrap();
        let Err(failed) = different(scanned).commit(&mut alice.disk) else {
            panic!("saved on a full disk")
        };
        assert_eq!(failed.error, DiskFull);
        assert!(failed.invitation.export().as_bytes() == before.as_bytes());
        assert_eq!((alice.disk.record, alice.disk.remains), (disk.record, None));
        let refused = failed.invitation.secret_for(&alice.suite, &other.reply()).err();
        assert_eq!(refused, Some(RefusedReply::NotTheCard));
        let scanned = failed.invitation.scan(&alice.suite, &other.card(), Source::Camera).unwrap();
        let _ = different(scanned);
    }

    /// Every truncation, one byte more, and every other kind or version of record.
    #[test]
    fn a_record_that_is_not_whole_or_not_of_its_kind_is_refused() {
        let refused_by = |bytes: &[u8], inviter: bool| {
            let error = if inviter {
                IssuedInvitation::import(&record(bytes)).err()
            } else {
                Replier::import(&record(bytes)).err()
            };
            assert_eq!(error, Some(CorruptRecord), "{} bytes", bytes.len());
        };
        let issued = inviter_records().map(|(bytes, _)| (bytes, true));
        let prepared =
            MODES.map(|(mode, _)| (bruno(&alice(mode).code()).disk.record.unwrap(), false));
        for (bytes, inviter) in issued.into_iter().chain(prepared) {
            (0..bytes.len()).for_each(|len| refused_by(&bytes[..len], inviter));
            refused_by(&[&bytes[..], &[0]].concat(), inviter);
            // As the other side of an invitation.
            refused_by(&bytes, !inviter);
            for at in [0, 1] {
                for other in (0..=0xff).filter(|other| *other != bytes[at]) {
                    let mut changed = bytes.clone();
                    changed[at] = other;
                    refused_by(&changed, inviter);
                }
            }
        }
        let suite = FakeSuite::default();
        let keys = InvitationKeys::generate(&suite, day(TODAY), &mut FakeRng::new(1)).export();
        let replier = ReplierKeys::generate(&suite, &mut FakeRng::new(1)).export();
        for bytes in [keys.as_bytes(), replier.as_bytes()] {
            refused_by(bytes, true);
            refused_by(bytes, false);
        }
    }

    /// The records of the session do not read those of the invitation either.
    #[test]
    fn the_keys_of_a_session_are_not_read_from_an_invitation() {
        for (bytes, _) in inviter_records() {
            assert_eq!(InvitationKeys::import(&record(&bytes)).err(), Some(CorruptRecord));
        }
        let bytes = bruno(&alice(Mode::InPerson).code()).disk.record.unwrap();
        assert_eq!(ReplierKeys::import(&record(&bytes)).err(), Some(CorruptRecord));
    }

    /// Trap R03.
    #[test]
    fn debug_output_shows_neither_codes_nor_keys() {
        let (alice, bruno) = honest(Mode::InPerson);
        let auth = AuthHash::new(alice.auth());
        let card = ReplyCard::parse(&bruno.suite, &bruno.card(), &auth).unwrap();
        assert_eq!(format!("{card:?}"), "ReplyCard(<redacted>)");
        let shown = format!("{:?}", alice.issued.invitation());
        assert_eq!(shown, "Invitation(<redacted>)");
        let Err(refused) = alice.issued.scan(&alice.suite, &[], Source::Camera) else {
            panic!("accepted an empty card")
        };
        assert_eq!(format!("{refused:?}"), "RefusedCard { cause: Malformed, .. }");
        let scan =
            first(refused.invitation.scan(&alice.suite, &bruno.card(), Source::Camera).unwrap());
        let mut full = FakeDisk { full: true, ..FakeDisk::default() };
        let Err(failed) = scan.commit(&mut full) else { panic!("saved on a full disk") };
        assert_eq!(format!("{failed:?}"), "NotSaved { error: DiskFull, .. }");
        let Ok(found) = bruno.verify(&alice.drawn.offer) else { panic!("block refused") };
        assert!(format!("{found:?}").contains("InviterRandom(<redacted>)"));
    }

    /// Never a code that was not derived.
    #[test]
    fn a_suite_that_fails_gives_no_safety_code() {
        let suite = FakeSchedule::default();
        let th = TranscriptHash::new([7; 32]);
        assert!(SafetyCode::of(&suite, &th).is_ok());
        suite.broken.set(true);
        assert_eq!(SafetyCode::of(&suite, &th), Err(SuiteFailure));
    }

    /// Trap D15: any other transcript, any other code.
    #[test]
    fn every_bit_of_the_transcript_changes_the_code() {
        let suite = FakeSchedule::default();
        let of = |th: &[u8]| {
            SafetyCode::of(&suite, &TranscriptHash::new(th.try_into().unwrap())).unwrap()
        };
        for bit in 0..256 {
            assert_ne!(of(&flipped(&[7; 32], bit)), of(&[7; 32]), "bit {bit}");
        }
    }
}
