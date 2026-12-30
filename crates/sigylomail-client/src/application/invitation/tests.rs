//! The invitation with doubles, against RFC 0001, §7.2. The fixed vectors are in
//! `sigylowire-crypto`.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::fmt::Debug;

use sigylowire_core::SlotDay;
use zeroize::Zeroizing;

use super::{
    Answer, Cancellation, CardRefusal, InvalidExpiry, Invitation, IssueError, IssuedInvitation,
    MalformedCard, MalformedInvitation, Mode, Preparation, PrepareError, ReceivedInvitation,
    RefusedInvitation, RefusedOffer, RefusedReply, Replier, ReplyCard, SafetyCode, ScanError,
    Scanned, ShownCard, Source,
    fakes::{
        Call, DiskFull, FakeDisk, FakeSchedule, Saved, auth_hash, card_checksum, card_digest,
        flow_secret, in_person_secret, invitation_checksum, safety_bytes,
    },
};
use crate::application::contact::{
    Opened,
    fakes::{FakeContacts, Kind},
};
use crate::application::session::{
    AuthHash, CorruptRecord, Envelope, InvitationKeys, ReceiveError, Record, Refusal, ReplierKeys,
    ReplyError, Session, SuiteFailure, TranscriptHash,
    fakes::{self, Crash, Event, FakeRng, FakeSuite, Key, LOW_ORDER, dh_public, kem_public},
};

const TODAY: u32 = 100;
/// The latest allowed. `D0` is then the day before the issue.
const EXPIRY: u32 = TODAY + 29;
const FIRST_DAY: u32 = TODAY - 1;
const MODES: [(Mode, u8); 2] = [(Mode::Remote, 0), (Mode::InPerson, 1)];
/// The 24 ASCII bytes of SW-147.
const MARKER: &[u8] = b"SigyloWire/1/invite-used";
/// Where a saved inviter has the day of its keys, and the flag before the card.
const DAY_AT: usize = 2 + 70 + 32;
const FLAG_AT: usize = DAY_AT + 4 + 32 + 32 + 64 + 1_636;
/// The keys do not open what this envelope seals, or its keys are not to be used.
const DIVERGED: RefusedReply = RefusedReply::Handshake(ReceiveError::Refused(Refusal::Diverged));

fn day(number: u32) -> SlotDay {
    SlotDay::new(number)
}

fn record(bytes: &[u8]) -> Record {
    Record::new(Zeroizing::new(bytes.into()))
}

/// The session in the contact of this store, to look inside it. Before it a pending
/// contact has 8 bytes and a confirmed one 3.
fn session_in(store: &FakeContacts, mode: Mode) -> Session {
    let head = if mode == Mode::Remote { 8 } else { 3 };
    let saved = store.record.as_ref().unwrap();
    assert_eq!(saved[..2], [1, 7], "not the record of a contact");
    Session::import(&record(&saved[head..])).unwrap()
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

/// The same envelope with other keys of the replier.
fn spliced(envelope: &[u8], identity: &Key, ephemeral: &Key) -> Vec<u8> {
    [&envelope[..80], identity, ephemeral, &envelope[144..]].concat()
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
    let issued =
        IssuedInvitation::issue(&suite, &mut disk, mode, day(EXPIRY), day(TODAY), &mut rng);
    let Ok(issued) = issued else { panic!("an invitation with a valid expiry day was not issued") };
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

    /// The same invitation, for an attempt that would consume it.
    fn copy(&self) -> IssuedInvitation {
        IssuedInvitation::import(&self.issued.export()).unwrap()
    }

    /// Scans a card that is neither refused nor a different one.
    fn scan(mut self, card: &[u8]) -> Self {
        let scanned =
            self.issued.scan(&self.suite, &mut self.disk, card, Source::Camera, day(TODAY));
        self.issued = ready_inviter(scanned);
        self
    }

    /// Checks that a card is refused for this reason and that nothing changed.
    fn refuses(self, card: &[u8], source: Source, cause: CardRefusal) -> Self {
        self.refuses_at(TODAY, card, source, cause)
    }

    fn refuses_at(mut self, today: u32, card: &[u8], source: Source, cause: CardRefusal) -> Self {
        let (before, disk) = (self.issued.export(), self.disk.clone());
        let scanned = self.issued.scan(&self.suite, &mut self.disk, card, source, day(today));
        let Err(ScanError::Refused { invitation, cause: found }) = scanned else {
            panic!("a card was not refused, expected: {cause:?}")
        };
        assert_eq!(found, cause);
        assert!(invitation.export().as_bytes() == before.as_bytes());
        assert!(self.disk == disk, "a refused card wrote to the store");
        self.issued = invitation;
        self
    }

    /// Scans a different card. Returns what is left in the store.
    fn cancelled_by(mut self, card: &[u8]) -> FakeDisk {
        let scanned =
            self.issued.scan(&self.suite, &mut self.disk, card, Source::Camera, day(TODAY));
        assert!(matches!(scanned, Ok(Scanned::Cancelled)), "a different card did not cancel");
        self.disk
    }

    /// The session of the contact that a reply opens with a copy of the invitation, saved.
    fn admits(&self, reply: &[u8]) -> Session {
        let accepted = self.copy().accept(&self.suite, reply, day(TODAY + 5));
        let accepted = accepted.unwrap_or_else(|error| panic!("a genuine reply: {error:?}"));
        let mut store = FakeContacts::default();
        let Ok((contact, _)) = accepted.commit(&mut store) else {
            panic!("an accepted reply was not saved")
        };
        assert_eq!(store.commits, [Kind::Accepted]);
        let session = session_in(&store, self.issued.invitation().mode());
        assert!(store.record.unwrap() == contact.export().as_bytes());
        session
    }

    /// Checks that a message is refused for this reason and the invitation comes back.
    fn declines(&self, message: &[u8], cause: RefusedReply) {
        self.declines_at(TODAY, message, cause);
    }

    fn declines_at(&self, today: u32, message: &[u8], cause: RefusedReply) {
        let Err(refused) = self.copy().accept(&self.suite, message, day(today)) else {
            panic!("accepted a message, expected: {cause:?}")
        };
        assert_eq!(refused.error, cause);
        assert!(refused.invitation.export().as_bytes() == self.issued.export().as_bytes());
    }
}

fn ready_inviter<E: Debug>(scanned: Result<Scanned, ScanError<E>>) -> IssuedInvitation {
    match scanned {
        Ok(Scanned::Ready(issued)) => issued,
        Ok(Scanned::Cancelled) => panic!("the card was taken for a different one"),
        Err(error) => panic!("a valid card was not taken: {error:?}"),
    }
}

/// The `oob_secret` of every handshake made with this suite.
fn oob_secrets(suite: &FakeSchedule) -> Vec<Key> {
    let events = suite.session.events();
    let oob = |event: &Event| match event {
        Event::Handshake { oob, .. } => Some(*oob),
        _ => None,
    };
    events.iter().filter_map(oob).collect()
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
    opened.prepare(suite, disk, day(TODAY), rng)
}

/// The card of an invitation already answered, if the store still has it.
fn answered(scanned: Result<Preparation, PrepareError<DiskFull>>) -> Option<ShownCard> {
    match scanned {
        Ok(Preparation::Answered(card)) => card,
        Ok(Preparation::Ready(_)) => panic!("an answered invitation was prepared again"),
        Err(error) => panic!("an answered invitation: {error:?}"),
    }
}

/// The keys that are saved after a scan, new or not.
fn ready(scanned: Result<Preparation, PrepareError<DiskFull>>) -> Replier {
    match scanned {
        Ok(Preparation::Ready(replier)) => replier,
        Ok(Preparation::Answered(_)) => panic!("an open invitation taken for an answered one"),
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

    /// The same replier, for an attempt that would consume it.
    fn copy(&self) -> Replier {
        Replier::import(&self.suite, &self.replier.export()).unwrap()
    }

    /// Checks that a message is refused for this reason, that nothing was drawn and that
    /// the replier comes back. Returns what it cost.
    fn refuses(&self, message: &[u8], cause: RefusedOffer) -> Vec<Call> {
        self.refuses_at(TODAY, message, cause)
    }

    fn refuses_at(&self, today: u32, message: &[u8], cause: RefusedOffer) -> Vec<Call> {
        let (replier, mut rng) = (self.copy(), FakeRng::new(300));
        self.suite.take_calls();
        self.suite.session.take_events();
        let answer = replier.reply(&self.suite, message, day(today), &mut rng);
        let calls = self.suite.take_calls();
        let Err(refused) = answer else { panic!("answered a message, expected: {cause:?}") };
        assert_eq!(refused.cause, cause);
        assert!(refused.replier.export().as_bytes() == self.replier.export().as_bytes());
        assert_eq!(rng.sizes_from(0), [], "a refusal drew randomness");
        assert_eq!(self.suite.session.events(), [], "a refusal began the handshake");
        calls
    }

    /// The reply of a copy of the replier to a genuine offer, saved. Checks that the
    /// session is of that day, and that the card comes out as it was.
    fn accepts_at(&self, today: u32, offer: &[u8]) -> (Session, Envelope) {
        let (session, envelope, shown) = self.replies_at(today, offer);
        let shown = shown.map(|card| card.encode(&self.suite).to_vec());
        assert_eq!(shown, self.replier.card(&self.suite).map(|card| card.to_vec()));
        (session, envelope)
    }

    fn replies_at(&self, today: u32, offer: &[u8]) -> (Session, Envelope, Option<ShownCard>) {
        let (replier, mut rng) = (self.copy(), FakeRng::new(300));
        let answer = replier.reply(&self.suite, offer, day(today), &mut rng);
        let reply = match answer {
            Ok(Answer::Reply(reply)) => reply,
            Ok(Answer::Used(_)) => panic!("a block was taken for the marker"),
            Err(error) => panic!("the block of the invitation: {error:?}"),
        };
        let mut store = FakeContacts::default();
        let (contact, envelope, shown) = reply.commit(&mut store).unwrap();
        let mode = self.replier.card(&self.suite).map_or(Mode::Remote, |_| Mode::InPerson);
        assert_eq!(matches!(contact, Opened::Pending(_)), mode == Mode::Remote);
        let session = session_in(&store, mode);
        assert_eq!(store.commits, [Kind::Replied]);
        assert_eq!(store.outbox, [envelope.as_bytes()]);
        assert_eq!((session.today(), session.recovery_day()), (day(today), day(today)));
        (session, envelope, shown)
    }

    fn accepts(&self, offer: &[u8]) -> (Session, Envelope) {
        self.accepts_at(TODAY, offer)
    }

    /// The bytes of the reply to a genuine offer.
    fn reply(&self, offer: &[u8]) -> Vec<u8> {
        self.accepts(offer).1.as_bytes().to_vec()
    }

    /// Checks that the marker is only a notice.
    fn is_told_of_use(&self) {
        let (replier, mut rng) = (self.copy(), FakeRng::new(300));
        let answer = replier.reply(&self.suite, MARKER, day(TODAY), &mut rng);
        let Ok(Answer::Used(replier)) = answer else { panic!("the marker is not a notice") };
        assert!(replier.export().as_bytes() == self.replier.export().as_bytes());
        assert_eq!(rng.sizes_from(0), []);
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
    let (suite, mut disk, mut rng) =
        (FakeSchedule::default(), FakeDisk::default(), FakeRng::new(1));
    let (expiry, today) = (day(EXPIRY), day(TODAY));
    let issued =
        IssuedInvitation::issue(&suite, &mut disk, Mode::Remote, expiry, today, &mut rng).ok();
    assert_eq!(rng.sizes_from(0), [32, 32, 32, 32, 64]);
    let (issued, drawn) = (issued.unwrap(), Drawn::from(&rng));
    assert!(issued.offer()[..] == drawn.offer);
    assert_eq!(issued.invitation().encode(&suite)[..], drawn.code(0));
}

/// Nobody sees an invitation that a restart would lose.
#[test]
fn an_issued_invitation_is_already_saved_as_it_is() {
    for (mode, _) in MODES {
        let alice = alice(mode);
        assert_eq!(alice.disk.commits, [Saved::Issued]);
        assert!(alice.disk.record.unwrap() == alice.issued.export().as_bytes());
    }
}

/// SW-129: the recovery starts from the day the keys were made, not from the expiry.
#[test]
fn the_keys_of_an_invitation_are_of_the_day_it_is_issued() {
    let alice = alice(Mode::Remote);
    let bruno = bruno(&alice.code());
    assert_eq!(alice.issued.export().as_bytes()[DAY_AT..DAY_AT + 4], TODAY.to_be_bytes());
    let session = alice.admits(&bruno.reply(&alice.drawn.offer));
    assert_eq!((session.today(), session.recovery_day()), (day(TODAY + 5), day(TODAY)));
}

/// SW-130.
#[test]
fn an_invitation_is_issued_only_with_an_expiry_day_from_today_to_29_days_later() {
    let issue = |today, expiry| {
        let (suite, mut disk, mut rng) =
            (FakeSchedule::default(), FakeDisk::default(), FakeRng::new(1));
        let (expiry, today) = (day(expiry), day(today));
        let error =
            IssuedInvitation::issue(&suite, &mut disk, Mode::Remote, expiry, today, &mut rng).err();
        let nothing = rng.draws.is_empty() && disk == FakeDisk::default();
        assert_eq!(error.is_some(), nothing, "a refusal drew or saved something");
        error
    };
    let refused = Some(IssueError::Expiry(InvalidExpiry));
    for expiry in [TODAY, TODAY + 1, TODAY + 29] {
        assert_eq!(issue(TODAY, expiry), None, "expiry {expiry}");
    }
    for expiry in [0, TODAY - 1, TODAY + 30, u32::MAX] {
        assert_eq!(issue(TODAY, expiry), refused, "expiry {expiry}");
    }
    // The first days of the calendar and the last ones.
    assert_eq!([issue(5, 29), issue(0, 29), issue(0, 30)], [refused; 3]);
    assert_eq!([issue(5, 30), issue(5, 34), issue(1, 30)], [None; 3]);
    assert_eq!([issue(u32::MAX, u32::MAX), issue(u32::MAX - 29, u32::MAX)], [None; 2]);
    assert_eq!(issue(u32::MAX - 30, u32::MAX), refused);
}

/// SW-131.
#[test]
fn the_offer_is_the_same_every_time_and_after_a_restart() {
    let alice = alice(Mode::Remote);
    // It carries `ra`: the type wipes it.
    let offer: Box<Zeroizing<[u8; 1_668]>> = alice.issued.offer();
    assert!(offer[..] == alice.drawn.offer);
    assert!(alice.issued.offer() == offer);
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
        let (mut disk, expiry, today) = (FakeDisk::default(), day(EXPIRY), day(TODAY));
        let issued =
            IssuedInvitation::issue(&suite, &mut disk, Mode::Remote, expiry, today, &mut rng)
                .unwrap_or_else(|error| panic!("not issued: {error}"));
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
    let saved = record(bruno.disk.record.as_ref().unwrap());
    let read = Replier::import(&bruno.suite, &saved).unwrap();
    assert_eq!(read.card(&bruno.suite).unwrap()[..], card);
}

/// SW-142: the saved card has neither `inv` nor private keys, and nothing if remote.
#[test]
fn the_card_is_saved_apart_with_only_the_auth_hash_of_its_invitation() {
    let alice = alice(Mode::InPerson);
    let bruno = bruno(&alice.code());
    let saved = bruno.disk.cards.get(&flow_secret(&alice.drawn.inv)).unwrap();
    let version = bruno.disk.record.as_ref().unwrap()[0];
    // The kind, then `auth_hash` and the fields of the card without the checksum.
    let expected = [&[version, 6][..], &alice.auth(), &bruno.card()[..65]].concat();
    assert_eq!(saved, &expected);
    let remote = alice_with(Mode::Remote, 1);
    assert!(bruno_with(&remote.code(), 100).disk.cards.is_empty());
}

/// SW-142: after the reply and after a restart, until the inviter has written.
#[test]
fn an_answered_invitation_shows_the_same_card_until_the_inviter_writes() {
    for (mode, _) in MODES {
        let alice = alice(mode);
        let mut bruno = bruno(&alice.code());
        let card = bruno.replier.card(&bruno.suite).map(|card| card.to_vec());
        let (_, envelope, shown) = bruno.replies_at(TODAY, &alice.drawn.offer);
        assert_eq!(shown.is_some(), mode == Mode::InPerson);
        if let Some(shown) = shown {
            let read = ShownCard::import(&shown.export()).unwrap();
            for shown in [&shown, &read] {
                assert_eq!(Some(shown.encode(&bruno.suite).to_vec()), card);
            }
            assert!(bruno.disk.cards.values().all(|saved| saved == shown.export().as_bytes()));
        }
        bruno.disk.replied();
        let (before, mut rng) = (bruno.disk.clone(), FakeRng::new(200));
        for _ in 0..2 {
            let suite = FakeSchedule::default();
            let again = answered(scanned_with(&alice.code(), &suite, &mut bruno.disk, &mut rng));
            assert_eq!(again.map(|card| card.encode(&suite).to_vec()), card);
        }
        assert!(bruno.disk == before && rng.draws.is_empty());
        // Scanned only now, it still admits the reply already made.
        let code = alice.code();
        match &card {
            Some(card) => alice.scan(card).admits(envelope.as_bytes()),
            None => alice.admits(envelope.as_bytes()),
        };
        bruno.disk.heard_from_the_inviter();
        let last = scanned_with(&code, &bruno.suite, &mut bruno.disk, &mut rng);
        assert!(answered(last).is_none());
    }
}

/// SW-130: an opened invitation may have waited for the user until another day.
#[test]
fn an_invitation_is_prepared_from_its_first_day_to_its_expiry_day() {
    let code = alice(Mode::InPerson).code();
    for today in [FIRST_DAY, TODAY, EXPIRY] {
        let (suite, mut disk) = (FakeSchedule::default(), FakeDisk::default());
        let opened = open(&code, Source::Camera, TODAY).unwrap_or_else(|error| panic!("{error}"));
        ready(opened.prepare(&suite, &mut disk, day(today), &mut FakeRng::new(100)));
        assert_eq!(disk.commits, [Saved::Prepared], "day {today}");
    }
}

/// SW-133, SW-141, and the `oob_secret` of §7.2 for the two modes.
#[test]
fn both_sides_open_the_same_session_with_the_secret_of_their_mode() {
    for (mode, _) in MODES {
        let alice = alice(mode);
        let bruno = bruno(&alice.code());
        let (alice, expected) = match bruno.conf {
            Some(conf) => {
                let expected = in_person_secret(&alice.drawn.inv, &conf);
                (alice.scan(&bruno.card()), expected)
            }
            None => {
                let inv = alice.drawn.inv;
                (alice, inv)
            }
        };
        let (theirs, envelope) = bruno.accepts(&alice.drawn.offer);
        let ours = alice.admits(envelope.as_bytes());
        assert_eq!(oob_secrets(&bruno.suite), [expected], "{mode:?}");
        assert_eq!(oob_secrets(&alice.suite), [expected], "{mode:?}");
        assert_eq!(ours.transcript_hash(), theirs.transcript_hash());
        let codes = [(&alice.suite, &ours), (&bruno.suite, &theirs)]
            .map(|(suite, session)| SafetyCode::of(suite, session.transcript_hash()).unwrap());
        assert_eq!(codes[0], codes[1]);
    }
}

/// The reply carries the keys that were saved, which are those of the card (SW-140).
#[test]
fn the_reply_is_made_with_the_prepared_keys() {
    let alice = alice(Mode::InPerson);
    let bruno = bruno(&alice.code());
    let reply = bruno.reply(&alice.drawn.offer);
    assert_eq!(reply[4..8], [0; 4]);
    assert_eq!(reply[80..144], [bruno.identity, bruno.ephemeral].concat());
}

/// SW-141: the card is saved by the scan, and survives a restart of the inviter.
#[test]
fn after_a_restart_the_scanned_card_still_admits_its_reply() {
    let alice = alice(Mode::InPerson);
    let bruno = bruno(&alice.code());
    let mut alice = alice.scan(&bruno.card());
    assert_eq!(alice.disk.commits, [Saved::Issued, Saved::CardScanned]);
    let saved = record(alice.disk.record.as_ref().unwrap());
    assert!(saved.as_bytes() == alice.issued.export().as_bytes());
    alice.issued = IssuedInvitation::import(&saved).unwrap();
    alice.admits(&bruno.reply(&alice.drawn.offer));
}

/// SW-141.
#[test]
fn the_same_card_scanned_again_changes_nothing() {
    let alice = alice(Mode::InPerson);
    let bruno = bruno(&alice.code());
    let mut alice = alice.scan(&bruno.card());
    let (before, disk) = (alice.issued.export(), alice.disk.clone());
    for _ in 0..2 {
        alice = alice.scan(&bruno.card());
    }
    assert!(alice.issued.export().as_bytes() == before.as_bytes());
    assert!(alice.disk == disk);
    // Nothing to save, so a full disk is no obstacle.
    alice.disk.full = true;
    let alice = alice.scan(&bruno.card());
    alice.admits(&bruno.reply(&alice.drawn.offer));
}

/// SW-141: the private keys, `inv` and `conf` go.
#[test]
fn a_cancellation_leaves_only_the_secret_of_the_flows_and_the_expiry_day() {
    let alice = alice(Mode::InPerson);
    let (genuine, other) = (bruno(&alice.code()), bruno_with(&alice.code(), 200));
    let flows = flow_secret(&alice.drawn.inv);
    let disk = alice.scan(&genuine.card()).cancelled_by(&other.card());
    assert_eq!((disk.record, disk.remains), (None, Some((flows, EXPIRY))));
    assert_eq!(disk.commits, [Saved::Issued, Saved::CardScanned, Saved::Cancelled]);
}

/// SW-130.
#[test]
fn the_block_of_the_invitation_is_accepted_from_the_first_day_to_the_expiry_day() {
    for (mode, _) in MODES {
        let alice = alice(mode);
        let bruno = bruno(&alice.code());
        bruno.accepts(&alice.issued.offer()[..]);
        for today in [FIRST_DAY, EXPIRY] {
            bruno.accepts_at(today, &alice.drawn.offer);
        }
    }
}

/// SW-132: the reply of the expiry day may be read the day after.
#[test]
fn a_reply_and_a_card_are_taken_until_the_day_that_follows_the_expiry_day() {
    for (mode, _) in MODES {
        let mut alice = alice(mode);
        let bruno = bruno(&alice.code());
        for today in [TODAY, EXPIRY, EXPIRY + 1] {
            if mode == Mode::InPerson {
                let (disk, card) = (&mut alice.disk, bruno.card());
                alice.issued = ready_inviter(alice.issued.scan(
                    &alice.suite,
                    disk,
                    &card,
                    Source::Camera,
                    day(today),
                ));
            }
            let reply = bruno.reply(&alice.drawn.offer);
            let accepted = alice.copy().accept(&alice.suite, &reply, day(today));
            assert_eq!(accepted.err().map(|refused| refused.error), None, "day {today}");
        }
    }
}

/// The handshake binds the `auth_hash` that was verified (SW-136).
#[test]
fn the_transcript_covers_the_auth_hash_of_the_invitation() {
    for (mode, flags) in MODES {
        let alice = alice(mode);
        let (session, envelope) = bruno(&alice.code()).accepts(&alice.drawn.offer);
        let auth = alice.drawn.auth(flags, EXPIRY);
        // The KEM field of an envelope is what follows its two keys.
        let block = &alice.drawn.offer[32..];
        let th = fakes::transcript(&auth, block, &envelope.as_bytes()[80..1_712]);
        assert_eq!(session.transcript_hash().as_bytes(), &th);
    }
}

/// SW-147, SW-148.
#[test]
fn the_marker_is_a_notice_and_the_block_is_still_accepted_afterwards() {
    for (mode, _) in MODES {
        let alice = alice(mode);
        let bruno = bruno(&alice.code());
        bruno.is_told_of_use();
        bruno.accepts(&alice.drawn.offer);
    }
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
        let read = Replier::import(&bruno.suite, &record(&bytes)).unwrap();
        assert!(read.export().as_bytes() == bytes);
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
        for today in [0, FIRST_DAY - 1, EXPIRY + 1, u32::MAX] {
            let opened = open(&alice.code(), Source::Camera, today);
            assert_eq!(opened.err(), Some(RefusedInvitation::OutOfDays), "day {today}");
            for message in [&alice.drawn.offer[..], MARKER, &[]] {
                let calls = bruno.refuses_at(today, message, RefusedOffer::OutOfDays);
                assert_eq!(calls, [], "day {today}");
            }
        }
    }

    /// SW-132: from then on the keys must go, and a different card has nothing to end.
    #[test]
    fn an_invitation_that_is_over_takes_neither_cards_nor_replies() {
        let (alice, bruno) = honest(Mode::InPerson);
        let (remote, guest) = honest(Mode::Remote);
        let reply = bruno.reply(&alice.drawn.offer);
        let other = bruno_with(&alice.code(), 200).card();
        for today in [EXPIRY + 2, u32::MAX] {
            // Before any other reason: no card yet, remote, not from the camera, malformed.
            alice.declines_at(today, &reply, RefusedReply::Over);
            remote.declines_at(today, &guest.reply(&remote.drawn.offer), RefusedReply::Over);
            remote.declines_at(today, &[], RefusedReply::Over);
        }
        let remote = remote.refuses_at(EXPIRY + 2, &other, Source::Camera, CardRefusal::Over);
        let _ = remote.refuses_at(u32::MAX, &[], Source::Other, CardRefusal::Over);
        let alice = alice.refuses_at(EXPIRY + 2, &bruno.card(), Source::Camera, CardRefusal::Over);
        let alice = alice.scan(&bruno.card());
        alice.declines_at(EXPIRY + 2, &reply, RefusedReply::Over);
        alice.suite.take_calls();
        alice.suite.session.take_events();
        let alice = alice.refuses_at(EXPIRY + 2, &bruno.card(), Source::Camera, CardRefusal::Over);
        let alice = alice.refuses_at(u32::MAX, &other, Source::Camera, CardRefusal::Over);
        alice.declines_at(u32::MAX, &reply, RefusedReply::Over);
        assert_eq!((alice.suite.take_calls(), alice.suite.session.events()), (vec![], vec![]));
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
        bruno.is_told_of_use();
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

    /// The code of an invitation with this offer: `auth_hash` is right whatever it says.
    fn authentic(offer: &[u8]) -> Vec<u8> {
        let auth = auth_hash([1, 0], EXPIRY, &offer[..32].try_into().unwrap(), &offer[32..]);
        code(1, 0, EXPIRY, &[1; 32], &auth)
    }

    /// SW-110, SW-111: an inviter that sends such keys gets no reply, and the replier
    /// stays for what else is found in `inv/A`.
    #[test]
    fn an_authentic_block_with_unusable_keys_gets_no_reply_and_costs_no_keys() {
        let offer = alice(Mode::Remote).drawn.offer;
        let mut forged = vec![offer.clone()];
        forged[0][100] = 0xff;
        for (at, key) in [36, 68].into_iter().flat_map(|at| LOW_ORDER.map(|key| (at, key))) {
            let mut offer = offer.clone();
            offer[at..at + 32].copy_from_slice(&key);
            forged.push(offer);
        }
        for offer in forged {
            let bruno = bruno(&authentic(&offer));
            let answer =
                bruno.copy().reply(&bruno.suite, &offer, day(TODAY), &mut FakeRng::new(300));
            let Err(refused) = answer else { panic!("replied to a block with unusable keys") };
            assert_eq!(refused.cause, RefusedOffer::Handshake(ReplyError::InvalidBlock));
            assert!(refused.replier.export().as_bytes() == bruno.replier.export().as_bytes());
        }
    }

    /// Whichever derivation fails, both sides can try again.
    #[test]
    fn a_library_that_fails_costs_neither_the_replier_nor_the_invitation() {
        let (alice, bruno) = honest(Mode::InPerson);
        let alice = alice.scan(&bruno.card());
        let reply = bruno.reply(&alice.drawn.offer);
        let (offer, mut failures) = (&alice.drawn.offer, [0; 2]);
        loop {
            let replier = bruno.copy();
            bruno.suite.session.fail_at(failures[0]);
            let answer = replier.reply(&bruno.suite, offer, day(TODAY), &mut FakeRng::new(300));
            let Err(refused) = answer else { break };
            assert_eq!(refused.cause, RefusedOffer::Handshake(ReplyError::Suite(SuiteFailure)));
            assert!(refused.replier.export().as_bytes() == bruno.replier.export().as_bytes());
            failures[0] += 1;
        }
        let failure = RefusedReply::Handshake(ReceiveError::Suite(SuiteFailure));
        loop {
            let issued = alice.copy();
            alice.suite.session.fail_at(failures[1]);
            let Err(refused) = issued.accept(&alice.suite, &reply, day(TODAY)) else { break };
            assert_eq!(refused.error, failure);
            assert!(refused.invitation.export().as_bytes() == alice.issued.export().as_bytes());
            failures[1] += 1;
        }
        assert!(failures[0] > 2 && failures[1] > 2, "{failures:?}");
        assert!(alice.suite.session.stop_failing() && bruno.suite.session.stop_failing());
        alice.admits(&bruno.reply(offer));
    }

    /// SW-130: in constant time over all 32 bytes, not over the first ones.
    #[test]
    fn an_auth_hash_that_differs_in_any_bit_is_not_the_one_of_the_block() {
        let (alice, _) = honest(Mode::Remote);
        let (inv, auth) = (alice.drawn.inv, alice.drawn.auth(0, EXPIRY));
        for bit in 0..256 {
            let auth = flipped(&auth, bit).try_into().unwrap();
            let bruno = bruno(&code(1, 0, EXPIRY, &inv, &auth));
            bruno.refuses(&alice.drawn.offer, RefusedOffer::NotAuthentic);
        }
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
        alice.admits(&bruno.reply(&alice.drawn.offer));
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
        alice.admits(&genuine.reply(&alice.drawn.offer));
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
    /// A card is different even if only one bit of `conf` or of the hash is.
    #[test]
    fn a_different_valid_card_ends_the_invitation_in_either_order() {
        let auth = alice(Mode::InPerson).auth();
        let head = [[0xc1; 32], [0xc2; 32]].concat();
        let card = |head: &[u8]| {
            card_code(1, &head[..32].try_into().unwrap(), &head[32..].try_into().unwrap(), &auth)
        };
        for bit in 0..64 * 8 {
            let mut cards = [card(&head), card(&flipped(&head, bit))];
            if bit % 2 == 1 {
                cards.reverse();
            }
            let disk = alice(Mode::InPerson).scan(&cards[0]).cancelled_by(&cards[1]);
            assert_eq!(disk.record, None, "bit {bit}");
        }
    }

    /// SW-141.
    #[test]
    fn before_a_card_no_reply_is_accepted_whatever_it_is() {
        let (alice, bruno) = honest(Mode::InPerson);
        let reply = bruno.reply(&alice.drawn.offer);
        let mut other_step = reply.clone();
        other_step[7] = 1;
        alice.suite.session.take_events();
        for message in [&reply[..], &other_step, &[]] {
            alice.declines(message, RefusedReply::NoCardYet);
        }
        assert_eq!(alice.suite.session.events(), []);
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
            bruno.disk.replied();
            let card = bruno.replier.card(&bruno.suite).map(|card| card.to_vec());
            let (before, mut rng) = (bruno.disk.clone(), FakeRng::new(200));
            // The record of the card has `auth_hash`, but neither the mode nor the expiry
            // day: a code that changes only those is not told apart.
            let [other_mode, other_expiry, _] = conflicting(&code);
            for code in [other_mode, other_expiry, code] {
                let scanned = scanned_with(&code, &bruno.suite, &mut bruno.disk, &mut rng);
                // Only the first card.
                let shown = answered(scanned).map(|card| card.encode(&bruno.suite).to_vec());
                assert_eq!(shown, card);
            }
            assert_eq!(rng.sizes_from(0), []);
            assert!(bruno.disk == before);
        }
    }

    /// SW-140, SW-142: as before the reply, the first card does not answer the code of
    /// another inviter. Once no card is left there is nothing to compare.
    #[test]
    fn an_answered_secret_with_another_auth_hash_conflicts_while_its_card_is_saved() {
        let code = alice(Mode::InPerson).code();
        let mut bruno = bruno(&code);
        bruno.disk.replied();
        let (before, mut rng) = (bruno.disk.clone(), FakeRng::new(200));
        // Every bit of `auth_hash`, the last field before the checksum.
        let forged = (38 * 8..70 * 8).map(|bit| with_checksum(&flipped(&code[..70], bit)));
        for (bit, forged) in forged.enumerate() {
            let scanned = scanned_with(&forged, &bruno.suite, &mut bruno.disk, &mut rng);
            assert_eq!(scanned.err(), Some(PrepareError::Conflicting), "bit {bit}");
        }
        assert!(bruno.disk == before && rng.draws.is_empty());
        let genuine = answered(scanned_with(&code, &bruno.suite, &mut bruno.disk, &mut rng));
        assert_eq!(genuine.map(|card| card.encode(&bruno.suite).to_vec()), Some(bruno.card()));
        bruno.disk.heard_from_the_inviter();
        let [.., forged] = conflicting(&code);
        let scanned = scanned_with(&forged, &bruno.suite, &mut bruno.disk, &mut rng);
        assert!(answered(scanned).is_none());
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

    /// SW-142: nor does the card of an answered invitation, if it is not readable.
    #[test]
    fn a_corrupt_saved_card_is_never_replaced_nor_taken_for_a_missing_one() {
        let code = alice(Mode::InPerson).code();
        let mut bruno = bruno(&code);
        let replier = bruno.disk.record.clone().unwrap();
        bruno.disk.replied();
        let saved = bruno.disk.cards.values().next().unwrap().clone();
        let mut corrupt: Vec<_> = (0..saved.len()).map(|len| saved[..len].to_vec()).collect();
        corrupt.extend([[&saved[..], &[0]].concat(), replier]);
        // The version of the record, its kind and the version of the card.
        corrupt.extend([0, 1, 2 + 32].into_iter().flat_map(|at| {
            let saved = &saved;
            (at * 8..at * 8 + 8).map(move |bit| flipped(saved, bit))
        }));
        for bytes in corrupt {
            assert_eq!(ShownCard::import(&record(&bytes)).err(), Some(CorruptRecord));
            let mut disk = bruno.disk.clone();
            disk.cards.values_mut().for_each(|card| card.clone_from(&bytes));
            let (before, mut rng) = (disk.clone(), FakeRng::new(200));
            let error = scanned_with(&code, &bruno.suite, &mut disk, &mut rng).err();
            assert_eq!(error, Some(PrepareError::Corrupt(CorruptRecord)));
            assert!(disk == before && rng.draws.is_empty());
        }
        // Nor is it read as the keys of a replier.
        let error = Replier::import(&bruno.suite, &record(&saved)).err();
        assert_eq!(error, Some(CorruptRecord));
    }

    /// SW-130: judged before the store is asked, whatever it knows.
    #[test]
    fn outside_its_days_an_opened_invitation_is_not_prepared() {
        let code = alice(Mode::InPerson).code();
        let bruno = bruno(&code);
        let mut replied = bruno.disk.clone();
        replied.replied();
        let unreadable = FakeDisk { unreadable: true, ..FakeDisk::default() };
        for disk in [FakeDisk::default(), bruno.disk, replied, unreadable] {
            for today in [0, FIRST_DAY - 1, EXPIRY + 1, u32::MAX] {
                let opened =
                    open(&code, Source::Camera, TODAY).unwrap_or_else(|error| panic!("{error}"));
                let (suite, mut rng) = (FakeSchedule::default(), FakeRng::new(200));
                let mut after = disk.clone();
                let error = opened.prepare(&suite, &mut after, day(today), &mut rng).err();
                assert_eq!(error, Some(PrepareError::OutOfDays), "day {today}");
                assert!(after == disk && rng.draws.is_empty());
                assert_eq!(suite.take_calls(), []);
            }
        }
    }

    /// SW-141: both keys, each in its place. The refusal consumes nothing.
    #[test]
    fn a_reply_with_other_keys_than_those_of_the_card_is_refused_before_the_handshake() {
        let (alice, bruno) = honest(Mode::InPerson);
        let alice = alice.scan(&bruno.card());
        let reply = bruno.reply(&alice.drawn.offer);
        let (identity, ephemeral) = (&bruno.identity, &bruno.ephemeral);
        alice.suite.session.take_events();
        for forged in [
            spliced(&reply, identity, &[9; 32]),
            spliced(&reply, &[9; 32], ephemeral),
            spliced(&reply, ephemeral, identity),
            spliced(&reply, identity, identity),
            spliced(&reply, &flipped(identity, 255).try_into().unwrap(), ephemeral),
            spliced(&reply, identity, &flipped(ephemeral, 255).try_into().unwrap()),
        ] {
            alice.declines(&forged, RefusedReply::NotTheCard);
        }
        assert_eq!(alice.suite.session.events(), []);
        alice.admits(&reply);
    }

    /// SW-141: over all 32 bytes, not over the first ones.
    #[test]
    fn a_card_whose_hash_differs_in_any_bit_does_not_admit_the_reply() {
        let (genuine, bruno) = honest(Mode::InPerson);
        let reply = bruno.reply(&genuine.drawn.offer);
        let digest = card_digest(&bruno.identity, &bruno.ephemeral);
        let card = |digest: &Key| card_code(1, &bruno.conf.unwrap(), digest, &genuine.auth());
        alice(Mode::InPerson).scan(&card(&digest)).admits(&reply);
        for bit in 0..256 {
            let digest = flipped(&digest, bit).try_into().unwrap();
            let alice = alice(Mode::InPerson).scan(&card(&digest));
            alice.declines(&reply, RefusedReply::NotTheCard);
        }
    }

    /// SW-141. Mallory has read the code, so she has `inv` and the block, and she can
    /// find the reply of Bruno in `inv/B`. She does not have `conf`.
    #[test]
    fn a_genuine_reply_makes_no_envelope_of_somebody_else_acceptable() {
        let (alice, bruno) = honest(Mode::InPerson);
        let mallory = bruno_with(&alice.code(), 200);
        let alice = alice.scan(&bruno.card());
        let genuine = bruno.reply(&alice.drawn.offer);
        let hers = mallory.reply(&alice.drawn.offer);
        let with_his_keys = spliced(&hers, &bruno.identity, &bruno.ephemeral);
        let with_her_keys = spliced(&genuine, &mallory.identity, &mallory.ephemeral);
        let halves = [[&genuine[..1_712], &hers[1_712..]], [&hers[..1_712], &genuine[1_712..]]];
        let [his_head, her_head] = halves.map(|halves| halves.concat());
        // Before and after the genuine one passes the same checks, on the same invitation.
        for _ in 0..2 {
            for forged in [&hers, &with_her_keys, &her_head] {
                alice.declines(forged, RefusedReply::NotTheCard);
            }
            for forged in [&with_his_keys, &his_head] {
                alice.declines(forged, DIVERGED);
            }
            alice.admits(&genuine);
        }
    }

    /// Trap D18: whoever has `inv` and even the private keys of the card, but not `conf`.
    #[test]
    fn a_reply_made_without_the_secret_of_the_card_is_refused() {
        let (alice, bruno) = honest(Mode::InPerson);
        let digest = card_digest(&bruno.identity, &bruno.ephemeral);
        let card = |conf: &Key| card_code(1, conf, &digest, &alice.auth());
        let (genuine, other) = (card(&bruno.conf.unwrap()), card(&[7; 32]));
        let reply = bruno.reply(&alice.drawn.offer);
        let alice = alice.scan(&other);
        alice.declines(&reply, DIVERGED);
        assert_eq!(genuine, bruno.card());
    }

    /// SW-125: any bit that the handshake covers, in both modes.
    #[test]
    fn a_reply_with_a_bit_changed_is_refused_and_the_genuine_one_then_accepted() {
        for (mode, _) in MODES {
            let (alice, bruno) = honest(mode);
            let alice = match mode {
                Mode::InPerson => alice.scan(&bruno.card()),
                Mode::Remote => alice,
            };
            let reply = bruno.reply(&alice.drawn.offer);
            // `rnd`, the KEM field, the text and the tag.
            for at in [20, 144, 1_711, 1_712, 5_807, 5_808, 5_839] {
                alice.declines(&flipped(&reply, at * 8), DIVERGED);
            }
            alice.admits(&reply);
        }
    }

    /// In the other steps the same bytes are not the keys of the replier.
    #[test]
    fn a_message_that_is_no_envelope_of_step_zero_is_no_reply() {
        let (alice, bruno) = honest(Mode::InPerson);
        let alice = alice.scan(&bruno.card());
        let (remote, guest) = honest(Mode::Remote);
        for (alice, bruno) in [(&alice, &bruno), (&remote, &guest)] {
            let reply = bruno.reply(&alice.drawn.offer);
            let mut forged: Vec<_> = [1, 2, u32::MAX]
                .map(|step: u32| [&reply[..4], &step.to_be_bytes(), &reply[8..]].concat())
                .into();
            forged.extend([0, 1, 144, 5_839].map(|len| reply[..len].to_vec()));
            forged.push([&reply[..], &[0]].concat());
            // Version, suite and the two reserved bytes.
            forged.extend([0, 1, 2, 3].map(|at| flipped(&reply, at * 8 + 7)));
            alice.suite.take_calls();
            alice.suite.session.take_events();
            for forged in forged {
                alice.declines(&forged, RefusedReply::NotAReply);
            }
            assert_eq!((alice.suite.take_calls(), alice.suite.session.events()), (vec![], vec![]));
            alice.admits(&reply);
        }
    }

    /// The error of the store is all that comes back: neither code nor card.
    #[test]
    fn an_invitation_or_a_card_that_is_not_saved_is_not_shown() {
        let suite = FakeSchedule::default();
        let mut full = FakeDisk { full: true, ..FakeDisk::default() };
        let mut rng = FakeRng::new(1);
        let (expiry, today) = (day(EXPIRY), day(TODAY));
        let issued =
            IssuedInvitation::issue(&suite, &mut full, Mode::InPerson, expiry, today, &mut rng);
        assert_eq!(issued.err(), Some(IssueError::Store(DiskFull)));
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
        let (before, disk) = (alice.issued.export(), alice.disk.clone());
        alice.disk.full = true;
        let card = bruno.card();
        let scanned =
            alice.issued.scan(&alice.suite, &mut alice.disk, &card, Source::Camera, day(TODAY));
        let Err(ScanError::NotSaved { invitation, error }) = scanned else {
            panic!("saved on a full disk")
        };
        assert_eq!(error, DiskFull);
        assert!(invitation.export().as_bytes() == before.as_bytes());
        alice.disk.full = false;
        assert!(alice.disk == disk);
        alice.issued = invitation;
        let reply = bruno.reply(&alice.drawn.offer);
        alice.declines(&reply, RefusedReply::NoCardYet);
        alice.scan(&card).admits(&reply);
    }

    /// A second card that the store does not take.
    fn not_cancelled(alice: Alice, card: &[u8]) -> (Cancellation, FakeDisk) {
        let Alice { suite, mut disk, issued, .. } = alice;
        disk.full = true;
        let scanned = issued.scan(&suite, &mut disk, card, Source::Camera, day(TODAY));
        let Err(ScanError::NotCancelled { cancellation, error }) = scanned else {
            panic!("cancelled on a full disk")
        };
        assert_eq!(error, DiskFull);
        (cancellation, disk)
    }

    /// SW-141: the invitation has ended all the same. What comes back can only be
    /// committed: the documentation of the module checks that it has nothing else.
    #[test]
    fn a_cancellation_that_is_not_saved_can_be_committed_until_it_is() {
        let (alice, bruno) = honest(Mode::InPerson);
        let (inv, other) = (alice.drawn.inv, bruno_with(&alice.code(), 200).card());
        let alice = alice.scan(&bruno.card());
        let before = alice.disk.clone();
        let (mut cancellation, mut disk) = not_cancelled(alice, &other);
        for _ in 0..2 {
            let Err(failed) = cancellation.commit(&mut disk) else {
                panic!("saved on a full disk")
            };
            assert_eq!(failed.error, DiskFull);
            cancellation = failed.cancellation;
        }
        disk.full = false;
        assert!(disk == before, "a failed cancellation wrote to the store");
        cancellation.commit(&mut disk).unwrap();
        assert_eq!((&disk.record, disk.remains), (&None, Some((flow_secret(&inv), EXPIRY))));
        assert_eq!(disk.commits.last(), Some(&Saved::Cancelled));
    }

    /// SW-132, SW-138: nothing is shown, and the invitation is still good.
    #[test]
    fn a_session_that_the_inviter_does_not_save_gives_the_invitation_back() {
        for (mode, _) in MODES {
            let (alice, bruno) = honest(mode);
            let mut alice = match mode {
                Mode::InPerson => alice.scan(&bruno.card()),
                Mode::Remote => alice,
            };
            let (before, reply) = (alice.issued.export(), bruno.reply(&alice.drawn.offer));
            let mut full = FakeContacts { crash: Some(Crash::Refuses), ..FakeContacts::default() };
            let accepted = alice.issued.accept(&alice.suite, &reply, day(TODAY)).ok().unwrap();
            let Err(failed) = accepted.commit(&mut full) else { panic!("saved on a full disk") };
            assert_eq!(failed.error, fakes::DiskFull);
            assert!(full == FakeContacts::default());
            assert!(failed.invitation.export().as_bytes() == before.as_bytes());
            alice.issued = failed.invitation;
            alice.admits(&reply);
        }
    }

    /// SW-132, SW-140: the envelope is not released, and the keys are still in the store.
    #[test]
    fn a_session_that_the_replier_does_not_save_is_answered_again_from_the_store() {
        let (alice, mut bruno) = honest(Mode::InPerson);
        let alice = alice.scan(&bruno.card());
        let (offer, mut rng) = (&alice.drawn.offer, FakeRng::new(400));
        let mut full = FakeContacts { crash: Some(Crash::Refuses), ..FakeContacts::default() };
        let answer = bruno.copy().reply(&bruno.suite, offer, day(TODAY), &mut rng);
        let Ok(Answer::Reply(reply)) = answer else { panic!("no reply to a genuine offer") };
        assert_eq!(reply.commit(&mut full).err(), Some(fakes::DiskFull));
        assert!(full == FakeContacts::default());
        let mut none = FakeRng::new(500);
        let code = alice.code();
        bruno.replier = ready(scanned_with(&code, &bruno.suite, &mut bruno.disk, &mut none));
        assert_eq!(none.sizes_from(0), []);
        alice.admits(&bruno.reply(offer));
    }

    /// Every truncation, one byte more, and every other kind or version of record.
    #[test]
    fn a_record_that_is_not_whole_or_not_of_its_kind_is_refused() {
        let refused_by = |bytes: &[u8], inviter: bool| {
            let error = if inviter {
                IssuedInvitation::import(&record(bytes)).err()
            } else {
                Replier::import(&FakeSchedule::default(), &record(bytes)).err()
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

    /// SW-139: a remote invitation never has a card, nor does its replier.
    #[test]
    fn a_remote_record_with_a_card_is_corrupt() {
        let [remote, without, with] = inviter_records().map(|(bytes, _)| bytes);
        assert_eq!((without[FLAG_AT], without.len()), (0, FLAG_AT + 1));
        let add_card = |bytes: &[u8]| [&bytes[..FLAG_AT], &with[FLAG_AT..]].concat();
        // On the other mode the same bytes are the genuine record.
        assert!(add_card(&without) == with);
        let error = IssuedInvitation::import(&record(&add_card(&remote))).err();
        assert_eq!(error, Some(CorruptRecord));
        let [remote, in_person] = [Mode::Remote, Mode::InPerson]
            .map(|mode| bruno(&alice(mode).code()).disk.record.unwrap());
        let forged = [&remote[..], &in_person[remote.len()..]].concat();
        let error = Replier::import(&FakeSchedule::default(), &record(&forged)).err();
        assert_eq!(error, Some(CorruptRecord));
    }

    /// SW-140: a card that the inviter would then find different from the reply.
    #[test]
    fn a_saved_card_that_is_not_the_one_of_the_saved_keys_is_corrupt() {
        let code = alice(Mode::InPerson).code();
        let bruno = bruno(&code);
        let saved = bruno.disk.record.clone().unwrap();
        // After version, kind and invitation: each secret key, then its public one.
        let [identity, ephemeral] = [72 + 32, 72 + 96];
        let digest = 72 + 128 + 1 + 32;
        assert_eq!(saved.len(), digest + 32);
        assert_eq!(saved[identity..identity + 32], bruno.identity);
        assert_eq!(saved[ephemeral..ephemeral + 32], bruno.ephemeral);
        assert!(Replier::import(&bruno.suite, &record(&saved)).is_ok());
        for bit in [identity, ephemeral, digest].into_iter().flat_map(|at| at * 8..(at + 32) * 8) {
            let forged = flipped(&saved, bit);
            let error = Replier::import(&bruno.suite, &record(&forged)).err();
            assert_eq!(error, Some(CorruptRecord), "bit {bit}");
            let (mut disk, mut rng) = (bruno.disk.clone(), FakeRng::new(200));
            disk.known.values_mut().for_each(|known| *known = Some(forged.clone()));
            let before = disk.clone();
            let error = scanned_with(&code, &bruno.suite, &mut disk, &mut rng).err();
            assert_eq!(error, Some(PrepareError::Corrupt(CorruptRecord)), "bit {bit}");
            assert!(disk == before && rng.draws.is_empty());
        }
    }

    /// Trap R03.
    #[test]
    fn debug_output_shows_neither_codes_nor_keys() {
        let (mut alice, bruno) = honest(Mode::InPerson);
        let auth = AuthHash::new(alice.auth());
        let card = ReplyCard::parse(&bruno.suite, &bruno.card(), &auth).unwrap();
        assert_eq!(format!("{card:?}"), "ReplyCard(<redacted>)");
        let (.., shown) = bruno.replies_at(TODAY, &alice.drawn.offer);
        assert_eq!(format!("{shown:?}"), "Some(ShownCard(<redacted>))");
        let shown = format!("{:?}", alice.issued.invitation());
        assert_eq!(shown, "Invitation(<redacted>)");
        let refused = alice.copy().accept(&alice.suite, &[], day(TODAY)).err().unwrap();
        assert_eq!(format!("{refused:?}"), "Unaccepted { error: NoCardYet, .. }");
        let mut rng = FakeRng::new(300);
        let answer = bruno.copy().reply(&bruno.suite, &[], day(TODAY), &mut rng);
        let refused = answer.err().unwrap();
        assert_eq!(format!("{refused:?}"), "Unanswered { cause: Malformed, .. }");
        let scan = |issued: IssuedInvitation, disk: &mut FakeDisk, card: &[u8]| {
            issued.scan(&FakeSchedule::default(), disk, card, Source::Camera, day(TODAY)).err()
        };
        let refused = scan(alice.copy(), &mut alice.disk, &[]).unwrap();
        assert_eq!(format!("{refused:?}"), "Refused { cause: Malformed, .. }");
        let mut full = FakeDisk { full: true, ..FakeDisk::default() };
        let failed = scan(alice.copy(), &mut full, &bruno.card()).unwrap();
        assert_eq!(format!("{failed:?}"), "NotSaved { cause: DiskFull, .. }");
        let other = bruno_with(&alice.code(), 200).card();
        let failed = scan(alice.scan(&bruno.card()).issued, &mut full, &other).unwrap();
        assert_eq!(format!("{failed:?}"), "NotCancelled { cause: DiskFull, .. }");
        let ScanError::NotCancelled { cancellation, .. } = failed else { return };
        let failed = cancellation.commit(&mut full).err().unwrap();
        assert_eq!(format!("{failed:?}"), "NotCancelled { error: DiskFull, .. }");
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
