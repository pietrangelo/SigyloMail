//! The contact with doubles, against RFC 0001, §7.2 (SW-134, SW-143, SW-144).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::panic::{AssertUnwindSafe, catch_unwind};

use sigylowire_core::SlotDay;
use zeroize::Zeroizing;

use super::{
    Closed, Closing, ConfirmError, Contact, ContactError, Content, ContentKind, DayBegun,
    MessageId, NewDayError, NotClosed, NotConfirmed, NotReceived, Opened, PendingContact,
    ReceiveFailure, Unread,
    fakes::{FakeContacts, Kind, Peek},
};
use crate::application::{
    invitation::{
        Answer, IssuedInvitation, Mode, Preparation, ReceivedInvitation, Scanned, Source,
        fakes::{FakeDisk, FakeSchedule, in_person_secret},
    },
    session::{
        AuthHash, CorruptRecord, Envelope, OobSecret, Plaintext, PublicBlock, Record, Refusal,
        ReplierKeys, SendError, Session, SuiteFailure, VerifiedBlock,
        fakes::{Crash, Died, DiskFull, FakeRng, FakeStore},
    },
};

const TODAY: u32 = 100;
const EXPIRY: u32 = TODAY + 29;
/// The last day of a pending contact (SW-144).
const LIMIT: u32 = EXPIRY + 15;
/// In a saved pending contact: version, kind, status, limit, whether something is
/// held. In a confirmed one only the first three. Then the saved session.
const PENDING_HEAD: usize = 2 + 1 + 4 + 1;
const CONFIRMED_HEAD: usize = 2 + 1;

fn day(number: u32) -> SlotDay {
    SlotDay::new(number)
}

fn record(bytes: &[u8]) -> Record {
    Record::new(Zeroizing::new(bytes.into()))
}

fn id(number: u8) -> MessageId {
    MessageId::new([number; 16])
}

fn content(kind: ContentKind, number: u8) -> Content {
    let data: &[u8] = match kind {
        ContentKind::Mail | ContentKind::Reseed => &[number; 40],
        ContentKind::Confirmations | ContentKind::Filler => &[],
    };
    Content::new(kind, id(number), &[], data).unwrap()
}

fn mail(number: u8) -> Content {
    content(ContentKind::Mail, number)
}

fn bytes(content: &Content) -> Vec<u8> {
    content.encode().as_bytes().to_vec()
}

/// Checks that these are the bytes of a filler that says nothing. Returns its name.
fn is_filler(bytes: &[u8]) -> Vec<u8> {
    let id = bytes[8..24].to_vec();
    assert_ne!(id, [0; 16]);
    assert!(*bytes == [&[4, 0, 1, 0, 0, 0, 0, 0][..], &id, &[0; 4_072]].concat());
    id
}

/// One side of a contact, with its store.
struct Side<C> {
    suite: FakeSchedule,
    store: FakeContacts,
    rng: FakeRng,
    contact: C,
}

impl<C> Side<C> {
    fn with<D>(self, change: impl FnOnce(C) -> D) -> Side<D> {
        let Self { suite, store, rng, contact } = self;
        Side { suite, store, rng, contact: change(contact) }
    }
}

impl Side<Opened> {
    fn pending(self) -> Side<PendingContact> {
        self.with(|opened| match opened {
            Opened::Pending(contact) => contact,
            Opened::Confirmed(_) => panic!("a contact nobody confirmed is confirmed"),
        })
    }

    fn confirmed(self) -> Side<Contact> {
        self.with(|opened| match opened {
            Opened::Confirmed(contact) => contact,
            Opened::Pending(_) => panic!("a confirmed contact is pending"),
        })
    }
}

/// An invitation issued today, with its code and what is deposited in `inv/A`.
struct Issued {
    invitation: IssuedInvitation,
    code: Vec<u8>,
    offer: Vec<u8>,
}

fn issue(mode: Mode) -> Issued {
    let suite = FakeSchedule::default();
    let (mut disk, mut rng) = (FakeDisk::default(), FakeRng::new(1));
    let issued =
        IssuedInvitation::issue(&suite, &mut disk, mode, day(EXPIRY), day(TODAY), &mut rng);
    let invitation = issued.unwrap_or_else(|error| panic!("not issued: {error}"));
    let code = invitation.invitation().encode(&suite).to_vec();
    let offer = invitation.offer().to_vec();
    Issued { invitation, code, offer }
}

/// Whoever has the code answers with an honest client. Also gives the card, in person.
fn answer(issued: &Issued, seed: u64) -> (Side<Opened>, Option<Vec<u8>>) {
    let (suite, mut rng) = (FakeSchedule::default(), FakeRng::new(seed));
    let opened = ReceivedInvitation::open(&suite, &issued.code, Source::Camera, day(TODAY));
    let opened = opened.unwrap_or_else(|error| panic!("not opened: {error}"));
    let Ok(Preparation::Ready(replier)) =
        opened.prepare(&suite, &mut FakeDisk::default(), day(TODAY), &mut rng)
    else {
        panic!("an invitation was not prepared")
    };
    let card = replier.card(&suite).map(|card| card.to_vec());
    let first = rng.draws.len();
    let Ok(Answer::Reply(reply)) = replier.reply(&suite, &issued.offer, day(TODAY), &mut rng)
    else {
        panic!("no reply to a genuine offer")
    };
    // `msg_id` of the filler, encapsulation, `R_0`, `rnd`.
    assert_eq!(rng.sizes_from(first), [16, 32, 32, 32]);
    let mut store = FakeContacts::default();
    let (contact, _, _) = reply.commit(&mut store).unwrap();
    (Side { suite, store, rng, contact }, card)
}

/// The inviter takes the reply, and in person the card before it. Gives what comes out.
fn accept(issued: Issued, card: Option<Vec<u8>>, reply: &[u8]) -> (Side<Opened>, Option<Content>) {
    let suite = FakeSchedule::default();
    let mut invitation = issued.invitation;
    if let Some(card) = card {
        let mut disk = FakeDisk::default();
        let scanned = invitation.scan(&suite, &mut disk, &card, Source::Camera, day(TODAY));
        let Ok(Scanned::Ready(scanned)) = scanned else { panic!("the card was not taken") };
        invitation = scanned;
    }
    let accepted = invitation.accept(&suite, reply, day(TODAY));
    let accepted = accepted.unwrap_or_else(|error| panic!("a genuine reply: {error:?}"));
    let mut store = FakeContacts::default();
    let Ok((contact, first)) = accepted.commit(&mut store) else { panic!("not saved") };
    (Side { suite, store, rng: FakeRng::new(500), contact }, first)
}

/// Alice and Bruno, just met.
fn meet(mode: Mode) -> (Side<Opened>, Side<Opened>) {
    let issued = issue(mode);
    let (bruno, card) = answer(&issued, 100);
    let reply = bruno.store.outbox.first().cloned();
    let reply = reply.unwrap_or_else(|| panic!("the reply was not saved"));
    (accept(issued, card, &reply).0, bruno)
}

fn both_pending() -> (Side<PendingContact>, Side<PendingContact>) {
    let (alice, bruno) = meet(Mode::Remote);
    (alice.pending(), bruno.pending())
}

fn both_confirmed() -> (Side<Contact>, Side<Contact>) {
    let (alice, bruno) = meet(Mode::InPerson);
    (alice.confirmed(), bruno.confirmed())
}

/// Alice's contact is pending and Bruno has confirmed his.
fn one_confirmed() -> (Side<PendingContact>, Side<Contact>) {
    let (alice, bruno) = both_pending();
    (alice, bruno.confirm(TODAY))
}

/// Everything a contact has in memory, as its next filler would save it. Changes nothing.
fn state(contact: &mut PendingContact, today: u32) -> Vec<u8> {
    let (mut peek, mut rng) = (Peek::default(), FakeRng::new(900));
    let sent = contact.filler(&FakeSchedule::default(), &mut peek, day(today), &mut rng);
    assert!(matches!(sent, Err(ContactError::Store(DiskFull))));
    peek.0.unwrap()
}

/// As [`state`].
fn state_confirmed(contact: &mut Contact) -> Vec<u8> {
    let (mut peek, mut rng) = (Peek::default(), FakeRng::new(900));
    let sent = contact.filler(&FakeSchedule::default(), &mut peek, &mut rng);
    assert!(matches!(sent, Err(ContactError::Store(DiskFull))));
    peek.0.unwrap()
}

/// As [`state`], of the contact in this store.
fn saved_state(store: &FakeContacts) -> Vec<u8> {
    match store.restart() {
        Opened::Pending(mut contact) => state(&mut contact, TODAY),
        Opened::Confirmed(mut contact) => state_confirmed(&mut contact),
    }
}

type Received<R> = Result<R, ReceiveFailure<DiskFull>>;
type Sent = Result<Envelope, ContactError<SendError, DiskFull>>;

impl Side<PendingContact> {
    fn filler_at(&mut self, today: u32) -> Sent {
        self.contact.filler(&self.suite, &mut self.store, day(today), &mut self.rng)
    }

    /// A day within the limit: the contact comes back in every case.
    fn receive_at(&mut self, today: u32, message: &[u8]) -> Received<()> {
        let Opened::Pending(spare) = self.store.restart() else { panic!("saved as confirmed") };
        let contact = std::mem::replace(&mut self.contact, spare);
        let received = contact.receive(&self.suite, &mut self.store, message, day(today));
        let (contact, answer) = match received {
            Ok(contact) => (contact, Ok(())),
            Err(NotReceived::Refused { contact, error }) => {
                (contact, Err(ReceiveFailure::Refused(error)))
            }
            Err(NotReceived::NotSaved { contact, error }) => {
                (contact, Err(ReceiveFailure::NotSaved(error)))
            }
            Err(NotReceived::Suite { contact, error }) => {
                (contact, Err(ReceiveFailure::Suite(error)))
            }
            Err(NotReceived::Over { .. }) => panic!("over on day {today}"),
        };
        self.contact = contact;
        answer
    }

    /// A day after the limit. Gives the store and all that is left of the contact.
    fn receives_late(mut self, today: u32, message: &[u8]) -> (FakeContacts, Closing) {
        let late = self.contact.receive(&self.suite, &mut self.store, message, day(today));
        let Err(NotReceived::Over { closing }) = late else { panic!("not over on day {today}") };
        (self.store, closing)
    }

    fn state(&mut self) -> Vec<u8> {
        state(&mut self.contact, TODAY)
    }

    fn receives(&mut self, message: &[u8]) {
        assert_eq!(self.receive_at(TODAY, message), Ok(()));
    }

    fn confirm(mut self, today: u32) -> Side<Contact> {
        let confirmed = self.contact.confirm(&mut self.store, day(today));
        let contact = confirmed.unwrap_or_else(|failed| panic!("not confirmed: {failed:?}"));
        Side { suite: self.suite, store: self.store, rng: self.rng, contact }
    }

    fn begins(mut self, today: u32) -> Self {
        match self.contact.new_day(&mut self.store, day(today)) {
            Ok(DayBegun::Pending(contact)) => self.contact = contact,
            Ok(DayBegun::Closed(_)) => panic!("closed on day {today}"),
            Err(error) => panic!("day {today}: {error:?}"),
        }
        self
    }

    fn restarts(self) -> Self {
        let contact = self.store.restart();
        self.with(|_| contact).pending()
    }
}

impl Side<Contact> {
    fn write(&mut self, content: &Content) -> Vec<u8> {
        let sent = self.contact.write(&self.suite, &mut self.store, content, &mut self.rng);
        sent.unwrap_or_else(|error| panic!("not sent: {error}")).as_bytes().to_vec()
    }

    fn receive(&mut self, message: &[u8]) -> Received<Option<Content>> {
        self.contact.receive(&self.suite, &mut self.store, message)
    }

    /// Sends what no honest client sends: any 4096 bytes.
    fn send_raw(&mut self, text: [u8; 4_096]) -> Vec<u8> {
        let mut session = self.session();
        let text = Plaintext::new(Zeroizing::new(text));
        let outgoing = session.send(&self.suite, &text, &mut self.rng).unwrap();
        let envelope = outgoing.commit(&mut FakeStore::default()).unwrap();
        let saved = self.store.record.as_mut().unwrap();
        saved.splice(CONFIRMED_HEAD.., session.export().as_bytes().iter().copied());
        let Opened::Confirmed(contact) = self.store.restart() else {
            panic!("a confirmed contact did not come back")
        };
        self.contact = contact;
        envelope.as_bytes().to_vec()
    }

    /// As it was saved last.
    fn session(&self) -> Session {
        Session::import(&record(&self.store.record.as_ref().unwrap()[CONFIRMED_HEAD..])).unwrap()
    }

    fn state(&mut self) -> Vec<u8> {
        state_confirmed(&mut self.contact)
    }

    /// Receives what is not for the user, and so comes out.
    fn receives_protocol(&mut self, message: &[u8]) -> Content {
        self.receive(message).unwrap().unwrap()
    }

    /// Receives mail: only the store knows if the user must see it (SW-119).
    fn receives_mail(&mut self, message: &[u8]) {
        assert!(self.receive(message).unwrap().is_none(), "mail came out past the store");
    }
}

/// SW-143, and "in person is confirmed from the start".
#[test]
fn the_mode_of_the_invitation_decides_what_both_sides_get() {
    for (mode, pending) in [(Mode::Remote, true), (Mode::InPerson, false)] {
        let (alice, bruno) = meet(mode);
        for (side, kind) in [(alice, Kind::Accepted), (bruno, Kind::Replied)] {
            assert_eq!(side.store.commits, [kind]);
            let (memory, found) = match side.contact {
                Opened::Pending(mut contact) => (state(&mut contact, TODAY), true),
                Opened::Confirmed(mut contact) => (state_confirmed(&mut contact), false),
            };
            assert_eq!(found, pending, "{mode:?}");
            assert!(memory == saved_state(&side.store));
        }
    }
}

/// SW-133, SW-134.
#[test]
fn both_sides_have_the_same_safety_code_before_and_after_the_confirmation() {
    let (alice, bruno) = both_pending();
    let code = alice.contact.safety_code(&alice.suite).unwrap();
    assert_eq!(bruno.contact.safety_code(&bruno.suite), Ok(code.clone()));
    let alice = alice.confirm(TODAY);
    assert_eq!(alice.contact.safety_code(&alice.suite), Ok(code.clone()));
    let (alice, bruno) = both_confirmed();
    let other = alice.contact.safety_code(&alice.suite).unwrap();
    assert_eq!(bruno.contact.safety_code(&bruno.suite), Ok(other.clone()));
    assert_ne!(other, code);
}

/// Both sides save the same `th` and `flow_seed`, for the roots of the flows.
#[test]
fn both_sides_save_what_the_roots_of_the_flows_come_from() {
    for mode in [Mode::Remote, Mode::InPerson] {
        let (alice, bruno) = meet(mode);
        assert!(alice.store.flows.is_some());
        assert_eq!(alice.store.flows, bruno.store.flows);
    }
}

/// SW-143: in both modes. It is handled like every other message.
#[test]
fn the_first_message_is_filler() {
    for mode in [Mode::Remote, Mode::InPerson] {
        let issued = issue(mode);
        let (bruno, card) = answer(&issued, 100);
        let (alice, first) = accept(issued, card, &bruno.store.outbox[0]);
        assert_eq!(alice.store.protocol.len(), 1);
        let id = is_filler(&alice.store.protocol[0]);
        assert!(bruno.rng.draws.contains(&id), "not drawn for this message");
        assert_eq!((alice.store.acks, alice.store.dropped), (1, 0));
        assert!(alice.store.inbox.is_empty() && alice.store.held.is_empty());
        // Only a confirmed contact says what it was.
        assert_eq!(
            first.map(|content| content.kind()),
            match mode {
                Mode::Remote => None,
                Mode::InPerson => Some(ContentKind::Filler),
            }
        );
    }
}

/// SW-143.
#[test]
fn a_pending_contact_sends_filler_and_nothing_else() {
    let (mut alice, mut bruno) = both_pending();
    let mut ids = vec![is_filler(&alice.store.protocol[0])];
    for _ in 0..3 {
        let first = alice.rng.draws.len();
        let envelope = alice.filler_at(TODAY).unwrap();
        assert_eq!(alice.rng.draws[first].len(), 16);
        assert_eq!(alice.store.outbox.last().unwrap(), envelope.as_bytes());
        bruno.receives(envelope.as_bytes());
        ids.push(is_filler(bruno.store.protocol.last().unwrap()));
        let back = bruno.filler_at(TODAY).unwrap();
        alice.receives(back.as_bytes());
        ids.push(is_filler(alice.store.protocol.last().unwrap()));
    }
    assert_eq!(alice.store.commits[1..], [Kind::Sent, Kind::Received].repeat(3));
    let count = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), count, "two messages with one name");
}

/// SW-143: held in the order it came, delivered once, after a restart too.
#[test]
fn a_confirmation_delivers_what_was_held() {
    for restart in [false, true] {
        let (mut alice, mut bruno) = one_confirmed();
        let mails = [1, 2, 3].map(mail);
        for mail in &mails {
            alice.receives(&bruno.write(mail));
        }
        assert_eq!(alice.store.held, mails.each_ref().map(bytes));
        assert!(alice.store.inbox.is_empty());
        if restart {
            alice = alice.restarts();
        }
        let mut alice = alice.confirm(TODAY);
        assert_eq!(alice.store.inbox, mails.each_ref().map(bytes));
        assert!(alice.store.held.is_empty());
        assert_eq!(alice.store.commits.last(), Some(&Kind::Confirmed));
        assert!(matches!(alice.store.restart(), Opened::Confirmed(_)));
        // From now on mail is delivered at once.
        alice.receives_mail(&bruno.write(&mail(4)));
        assert_eq!(alice.store.inbox, [1, 2, 3, 4].map(|number| bytes(&mail(number))));
        // And confirmed to the sender.
        let ids = [1, 2, 3, 4].map(id);
        let confirms = Content::new(ContentKind::Confirmations, id(9), &ids, &[]).unwrap();
        let received = bruno.receives_protocol(&alice.write(&confirms));
        assert_eq!(received.confirmed(), ids);
    }
}

/// SW-143: on each side separately.
#[test]
fn the_confirmation_of_one_side_changes_nothing_on_the_other() {
    let (alice, mut bruno) = one_confirmed();
    let mut alice = alice.restarts();
    alice.receives(&bruno.write(&mail(1)));
    assert_eq!((alice.store.held.len(), alice.store.inbox.len()), (1, 0));
    let filler = alice.filler_at(TODAY).unwrap();
    is_filler(&bytes(&bruno.receives_protocol(filler.as_bytes())));
}

#[test]
fn confirmed_contacts_write_to_each_other_from_the_start() {
    let (mut alice, mut bruno) = both_confirmed();
    for number in 1..4 {
        bruno.receives_mail(&alice.write(&mail(number)));
        alice.receives_mail(&bruno.write(&mail(number)));
    }
    for side in [&alice, &bruno] {
        assert_eq!(side.store.inbox, [1, 2, 3].map(|number| bytes(&mail(number))));
    }
    assert!(alice.store.held.is_empty() && bruno.store.held.is_empty());
    for kind in [ContentKind::Reseed, ContentKind::Confirmations, ContentKind::Filler] {
        let sent = content(kind, 7);
        let received = bruno.receives_protocol(&alice.write(&sent));
        assert!(bytes(&received) == bytes(&sent));
        assert!(*bruno.store.protocol.last().unwrap() == bytes(&sent), "{kind:?}");
    }
    assert_eq!(bruno.store.inbox.len(), 3);
    let sent = alice.contact.filler(&alice.suite, &mut alice.store, &mut alice.rng).unwrap();
    is_filler(&bytes(&bruno.receives_protocol(sent.as_bytes())));
}

/// SW-144: everything goes, except the ACK_DELETEs. The user knows if mail was there.
#[test]
fn different_codes_close_the_contact_and_say_whether_mail_was_unread() {
    for (mails, restart) in [(0, false), (1, false), (2, true)] {
        let (mut alice, mut bruno) = one_confirmed();
        alice.receives(&bruno.write(&content(ContentKind::Filler, 1)));
        for number in 0..mails {
            alice.receives(&bruno.write(&mail(number)));
        }
        if restart {
            alice = alice.restarts();
        }
        let (mut store, before) = (alice.store.clone(), alice.store);
        let closed = alice.contact.differs(&mut store);
        assert_eq!(closed.unwrap(), Closed { unread: unread(mails > 0) });
        is_closed(&store, &before);
    }
}

fn unread(held: bool) -> Unread {
    if held { Unread::Mail } else { Unread::Nothing }
}

fn is_closed(store: &FakeContacts, before: &FakeContacts) {
    let commits = [&before.commits[..], &[Kind::Closed]].concat();
    let left = FakeContacts { acks: before.acks, commits, ..FakeContacts::default() };
    assert!(*store == left, "something of the contact is left, or was queued");
}

/// SW-144: the whole last day is good, on both sides, and nothing after it.
#[test]
fn a_pending_contact_ends_with_its_limit_day_on_both_sides() {
    let (mut alice, mut bruno) = both_pending();
    for today in [TODAY + 1, EXPIRY, LIMIT] {
        (alice, bruno) = (alice.begins(today), bruno.begins(today));
        let filler = alice.filler_at(today).unwrap();
        assert_eq!(bruno.receive_at(today, filler.as_bytes()), Ok(()));
        let filler = bruno.filler_at(today).unwrap();
        assert_eq!(alice.receive_at(today, filler.as_bytes()), Ok(()));
    }
    let last = alice.restarts().confirm(LIMIT);
    assert_eq!(last.store.commits.last(), Some(&Kind::Confirmed));
    let before = bruno.store.clone();
    let mut store = bruno.store;
    let Ok(DayBegun::Closed(closed)) = bruno.contact.new_day(&mut store, day(LIMIT + 1)) else {
        panic!("still open after the limit")
    };
    assert_eq!(closed, Closed { unread: Unread::Nothing });
    is_closed(&store, &before);
}

/// SW-144.
#[test]
fn a_confirmed_contact_is_not_closed_by_any_day() {
    let (alice, _) = both_pending();
    let (carla, _) = both_confirmed();
    for mut side in [alice.confirm(LIMIT), carla] {
        for today in [LIMIT, LIMIT + 1, LIMIT + 1_000, u32::MAX] {
            side.contact.new_day(&mut side.store, day(today)).unwrap();
            assert_eq!(side.store.commits.last(), Some(&Kind::NewDay));
            assert_eq!(side.session().today(), day(today));
            side.write(&mail(1));
        }
        assert!(matches!(side.store.restart(), Opened::Confirmed(_)));
    }
}

/// SW-119: as the session says, whatever the contact is.
#[test]
fn the_last_envelope_is_deposited_again_when_the_session_says_so() {
    let (_, mut bruno) = both_pending();
    let saved = bruno.store.record.clone().unwrap();
    let mut session = Session::import(&record(&saved[PENDING_HEAD..])).unwrap();
    let expected: Vec<_> = (0..2)
        .map(|_| {
            let again = session.deposit_again()?;
            Some(again.commit(&mut FakeStore::default()).unwrap().as_bytes().to_vec())
        })
        .collect();
    let again: Vec<_> = (0..2)
        .map(|_| {
            let again = bruno.contact.deposit_again(&mut bruno.store, day(TODAY)).unwrap();
            again.map(|envelope| envelope.as_bytes().to_vec())
        })
        .collect();
    assert_eq!(again, expected);
    assert!(bruno.store.record.unwrap()[PENDING_HEAD..] == *session.export().as_bytes());
    let (_, mut bruno) = both_confirmed();
    let mut session = bruno.session();
    let expected = session.deposit_again().is_some();
    let again = bruno.contact.deposit_again(&mut bruno.store).unwrap();
    assert_eq!(again.is_some(), expected);
}

/// What an operation saves is what stays in memory, whether something is held included
/// (SW-122, SW-144).
#[test]
fn after_every_operation_the_store_has_the_contact_that_is_in_memory() {
    type Operation = fn(Side<PendingContact>) -> Side<PendingContact>;
    let operations: [(Operation, Kind); 3] = [
        (
            |mut side| {
                assert!(side.filler_at(TODAY).is_ok());
                side
            },
            Kind::Sent,
        ),
        (
            |mut side| {
                let again = side.contact.deposit_again(&mut side.store, day(TODAY));
                assert!(again.unwrap().is_some());
                side
            },
            Kind::DepositedAgain,
        ),
        (|side| side.begins(TODAY + 1), Kind::NewDay),
    ];
    for (operation, kind) in operations {
        for mails in 0..2 {
            // Bruno has sent, so he has an envelope to deposit again.
            let (alice, bruno) = both_pending();
            let (mut alice, mut bruno) = (alice.confirm(TODAY), bruno);
            for number in 0..mails {
                bruno.receives(&alice.write(&mail(number)));
            }
            assert!(bruno.filler_at(TODAY).is_ok());
            let mut bruno = operation(bruno);
            assert_eq!(bruno.store.commits.last(), Some(&kind));
            assert!(bruno.state() == saved_state(&bruno.store), "{kind:?}, {mails} mails");
            // Still pending after a restart, and what is held is not forgotten.
            let mut bruno = bruno.restarts();
            let closed = bruno.contact.differs(&mut bruno.store).unwrap();
            assert_eq!(closed, Closed { unread: unread(mails > 0) }, "{kind:?}");
        }
    }
    let (mut alice, mut bruno) = both_confirmed();
    alice.receives_mail(&bruno.write(&mail(1)));
    assert!(alice.state() == saved_state(&alice.store));
    assert!(bruno.state() == saved_state(&bruno.store));
}

/// SW-144: a message that is not mail does not cancel the mail before it.
#[test]
fn held_mail_is_still_unread_after_other_messages() {
    for restart in [false, true] {
        let (mut alice, mut bruno) = one_confirmed();
        alice.receives(&bruno.write(&mail(1)));
        for kind in [ContentKind::Filler, ContentKind::Confirmations, ContentKind::Reseed] {
            alice.receives(&bruno.write(&content(kind, 2)));
        }
        alice.receives(&bruno.send_raw([0xff; 4_096]));
        if restart {
            alice = alice.restarts();
        }
        let closed = alice.contact.differs(&mut alice.store).unwrap();
        assert_eq!(closed, Closed { unread: Unread::Mail });
    }
}

/// SW-143: only user content is held. The rest is processed, and is no unread mail.
#[test]
fn what_is_not_mail_is_never_held() {
    for kind in [ContentKind::Reseed, ContentKind::Confirmations, ContentKind::Filler] {
        let (mut alice, mut bruno) = one_confirmed();
        alice.receives(&bruno.write(&content(kind, 7)));
        assert!(*alice.store.protocol.last().unwrap() == bytes(&content(kind, 7)), "{kind:?}");
        assert!(alice.store.held.is_empty() && alice.store.names.is_empty(), "{kind:?}");
        let closed = alice.contact.differs(&mut alice.store).unwrap();
        assert_eq!(closed, Closed { unread: Unread::Nothing }, "{kind:?}");
    }
}

/// SW-119: the sender encrypts it again with the same `msg_id`. It is held once and
/// delivered once, while the state and the ACK_DELETEs go on as always.
#[test]
fn a_mail_sent_again_is_held_and_delivered_once() {
    for restart in [false, true] {
        let again = |side: Side<PendingContact>| if restart { side.restarts() } else { side };
        let (mut alice, mut bruno) = one_confirmed();
        alice.receives(&bruno.write(&mail(1)));
        alice = again(alice);
        alice.receives(&bruno.write(&mail(1)));
        alice.receives(&bruno.write(&mail(2)));
        alice.receives(&bruno.write(&mail(1)));
        assert_eq!(alice.store.held, [1, 2].map(|number| bytes(&mail(number))));
        assert!(alice.store.to_confirm.is_empty(), "confirmed before the comparison");
        assert_eq!(alice.store.acks, 5);
        assert_eq!(alice.store.commits[1..], [Kind::Received; 4]);
        assert!(alice.state() == saved_state(&alice.store));

        let mut alice = again(alice).confirm(TODAY);
        assert_eq!(alice.store.inbox, [1, 2].map(|number| bytes(&mail(number))));
        assert_eq!(alice.store.to_confirm, [1, 2].map(id));
        if restart {
            let contact = alice.store.restart();
            alice = alice.with(|_| contact).confirmed();
        }
        // The confirmation was lost: he sends it once more.
        alice.receives_mail(&bruno.write(&mail(1)));
        alice.receives_mail(&bruno.write(&mail(3)));
        alice.receives_mail(&bruno.write(&mail(3)));
        assert_eq!(alice.store.inbox, [1, 2, 3].map(|number| bytes(&mail(number))));
        assert_eq!(alice.store.to_confirm, [1, 2, 1, 3, 3].map(id));
        assert_eq!(alice.store.acks, 8);
        assert!(alice.state() == saved_state(&alice.store));
    }
}

/// SW-119: the second copy is encrypted later, and confirms what came meanwhile. Held mail
/// and the other kinds confirm in the same way, but a pending contact has no mail to match.
#[test]
fn the_confirmations_in_every_message_reach_the_store_also_in_a_duplicate() {
    let carrying = |kind, number, confirmed: &[u8]| {
        let confirmed: Vec<_> = confirmed.iter().copied().map(id).collect();
        let data: &[u8] = if kind == ContentKind::Mail { &[1; 40] } else { &[] };
        Content::new(kind, id(number), &confirmed, data).unwrap()
    };
    let messages = [
        carrying(ContentKind::Mail, 1, &[50]),
        carrying(ContentKind::Mail, 1, &[50, 51]),
        carrying(ContentKind::Filler, 2, &[52]),
        carrying(ContentKind::Confirmations, 3, &[51, 53]),
    ];
    let expected = [50, 51, 52, 53].map(id);
    let (mut alice, mut bruno) = both_confirmed();
    for message in &messages {
        assert!(alice.receive(&bruno.write(message)).is_ok());
    }
    assert_eq!(alice.store.confirmed, expected);
    assert_eq!(alice.store.inbox, [bytes(&messages[0])]);
    let (mut alice, mut bruno) = one_confirmed();
    for message in &messages {
        alice.receives(&bruno.write(message));
    }
    assert_eq!(alice.store.confirmed, expected);
    assert_eq!(alice.store.held, [bytes(&messages[0])]);
}

/// SW-124, trap A08: whoever is at the cap of a step waits for a message from us.
#[test]
fn a_contact_says_when_the_peer_waits_for_a_message() {
    // The reply to the invitation was the first of the 2000 messages of his step.
    let (mut alice, mut bruno) = one_confirmed();
    let sent: Vec<_> = (0..1_999).map(|_| bruno.write(&mail(1))).collect();
    let (mut carla, mut dario) = both_confirmed();
    let theirs: Vec<_> = (0..1_999).map(|_| dario.write(&mail(1))).collect();
    // Of a step whose first messages are lost, the last but one is not enough.
    let (Some(near), Some(last)) = (sent.get(1_997), sent.last()) else { panic!("no step") };
    alice.receives(near);
    let due_before = alice.contact.reply_due();
    alice.receives(last);
    assert_eq!((due_before, alice.contact.reply_due()), (false, true));
    let mut alice = alice.restarts();
    assert!(alice.contact.reply_due(), "lost with the process");
    assert!(alice.filler_at(TODAY).is_ok());
    assert!(!alice.contact.reply_due(), "a filler is a reply");

    carla.receives_mail(&theirs[1_997]);
    assert!(!carla.contact.reply_due());
    carla.receives_mail(&theirs[1_998]);
    assert!(carla.contact.reply_due());
    let contact = carla.store.restart();
    let mut carla = carla.with(|_| contact).confirmed();
    assert!(carla.contact.reply_due(), "lost with the process");
    carla.write(&mail(1));
    assert!(!carla.contact.reply_due());
}

mod adversary {
    use super::*;

    /// SW-143, trap M: held mail leaves the same trace as any other message, to the
    /// caller, in the queue and on a confirmed contact.
    #[test]
    fn whatever_a_message_says_a_pending_contact_answers_the_same() {
        let mut junk = [0; 4_096];
        junk[0] = 0xff;
        let mut traces = Vec::new();
        for text in [
            *mail(1).encode().as_bytes(),
            *content(ContentKind::Reseed, 1).encode().as_bytes(),
            *content(ContentKind::Filler, 1).encode().as_bytes(),
            junk,
        ] {
            let (mut alice, mut bruno) = one_confirmed();
            let envelope = bruno.send_raw(text);
            alice.receives(&envelope);
            let (mut carla, mut dario) = both_confirmed();
            let envelope = dario.send_raw(text);
            assert!(carla.receive(&envelope).is_ok());
            for store in [alice.store, carla.store] {
                traces.push((store.acks, store.commits, store.outbox));
            }
        }
        assert!(traces.iter().all(|trace| *trace == traces[0]), "{:?}", traces[0].1);
        assert_eq!(traces[0].0, 2);
    }

    /// RFC 0001, §7.2: Mallory has read `inv`, and nothing tells her from Bruno. She
    /// gets a contact that never writes to her.
    #[test]
    fn whoever_answers_a_remote_invitation_with_only_inv_gets_no_mail() {
        let issued = issue(Mode::Remote);
        let (bruno, _) = answer(&issued, 100);
        let mallory = answer(&issued, 666).0.pending().confirm(TODAY);
        let (alice, first) = accept(issued, None, &mallory.store.outbox[0].clone());
        assert!(first.is_none());
        let (mut alice, mut mallory) = (alice.pending(), mallory);
        let filler = alice.filler_at(TODAY).unwrap();
        is_filler(&bytes(&mallory.receives_protocol(filler.as_bytes())));
        assert!(mallory.store.inbox.is_empty());
        alice.receives(&mallory.write(&mail(6)));
        assert!(alice.store.inbox.is_empty());
        // The codes differ, so Alice says so, and hears that something was held.
        let bruno = bruno.pending();
        let code = alice.contact.safety_code(&alice.suite).unwrap();
        assert_ne!(bruno.contact.safety_code(&bruno.suite), Ok(code));
        let closed = alice.contact.differs(&mut alice.store);
        assert_eq!(closed.unwrap(), Closed { unread: Unread::Mail });
        assert!(alice.store.outbox.is_empty());
    }

    /// SW-143: with a client of her own, Mallory writes mail already in the reply.
    #[test]
    fn mail_or_junk_in_the_first_message_is_handled_like_any_other() {
        let mut junk = *mail(1).encode().as_bytes();
        junk[4_095] = 1;
        for (text, held) in [(*mail(1).encode().as_bytes(), true), (junk, false)] {
            let issued = issue(Mode::Remote);
            let (suite, mut rng) = (FakeSchedule::default(), FakeRng::new(666));
            let [inv, auth] = [6, 38].map(|at| issued.code[at..at + 32].try_into().unwrap());
            let block = PublicBlock::parse(issued.offer[32..].try_into().unwrap()).unwrap();
            let block = VerifiedBlock::assume_verified(block, AuthHash::new(auth));
            let reply = Session::reply(
                &suite,
                ReplierKeys::generate(&suite, &mut rng),
                &block,
                OobSecret::new(Zeroizing::new(inv)),
                &Plaintext::new(Zeroizing::new(text)),
                day(TODAY),
                &mut rng,
            );
            let reply = reply.ok().unwrap().commit(&mut FakeStore::default()).unwrap().1;
            let (alice, first) = accept(issued, None, reply.as_bytes());
            let mut alice = alice.pending();
            assert!(first.is_none(), "a pending contact showed its first message");
            assert_eq!(alice.store.held.len(), usize::from(held));
            assert_eq!(alice.store.dropped, usize::from(!held));
            assert!(alice.store.inbox.is_empty() && alice.store.protocol.is_empty());
            assert_eq!(alice.store.acks, 1);
            let closed = alice.contact.differs(&mut alice.store);
            assert_eq!(closed.unwrap(), Closed { unread: unread(held) });
        }
    }

    /// Authentic and malformed: dropped, but the position is used (SW-061, SW-122).
    #[test]
    fn a_malformed_content_is_dropped_and_the_session_goes_on() {
        let (mut alice, mut bruno) = one_confirmed();
        let mut text = *mail(1).encode().as_bytes();
        text[24] = 1;
        let envelope = bruno.send_raw(text);
        alice.receives(&envelope);
        assert_eq!((alice.store.dropped, alice.store.acks), (1, 2));
        assert!(alice.store.held.is_empty());
        let again = alice.receive_at(TODAY, &envelope);
        let Err(ReceiveFailure::Refused(Refusal::Duplicate { .. })) = again else {
            panic!("a message was read twice: {again:?}")
        };
        alice.receives(&bruno.write(&mail(2)));
        assert_eq!(alice.store.held.len(), 1);
        let (mut carla, mut dario) = both_confirmed();
        let envelope = dario.send_raw(text);
        assert!(carla.receive(&envelope).unwrap().is_none());
        assert_eq!((carla.store.dropped, carla.store.inbox.len()), (1, 0));
    }

    /// SW-121: what the session refuses changes nothing and is saved nowhere.
    #[test]
    fn a_refused_envelope_leaves_contact_and_store_as_they_were() {
        let (mut alice, mut bruno) = one_confirmed();
        let envelope = bruno.write(&mail(1));
        let mut forged = envelope.clone();
        forged[5_839] ^= 1;
        let (before, store) = (alice.state(), alice.store.clone());
        let diverged = Err(ReceiveFailure::Refused(Refusal::Diverged));
        for message in [&forged[..], &envelope[1..], &[]] {
            assert_eq!(alice.receive_at(TODAY, message), diverged);
        }
        assert!(alice.state() == before);
        assert!(alice.store == store);
        alice.receives(&envelope);
        let (mut carla, mut dario) = both_confirmed();
        let envelope = dario.write(&mail(1));
        assert_eq!(carla.receive(&forged).err(), diverged.err());
        carla.receives_mail(&envelope);
        assert_eq!(carla.store.inbox, [bytes(&mail(1))]);
    }

    /// SW-144: from the day after the limit, whichever operation comes first.
    #[test]
    fn after_the_limit_a_pending_contact_can_only_be_closed() {
        for today in [LIMIT + 1, LIMIT + 2, u32::MAX] {
            let (mut alice, mut bruno) = one_confirmed();
            alice.receives(&bruno.write(&mail(1)));
            let store = alice.store.clone();
            assert!(matches!(alice.filler_at(today), Err(ContactError::Over)));
            let again = alice.contact.deposit_again(&mut alice.store, day(today));
            assert!(matches!(again, Err(ContactError::Over)));
            let refused = alice.contact.confirm(&mut alice.store, day(today));
            let Err(NotConfirmed { contact, error: ConfirmError::Over }) = refused else {
                panic!("confirmed after the limit")
            };
            assert!(alice.store == store, "a refusal wrote to the store");
            let Ok(DayBegun::Closed(closed)) = contact.new_day(&mut alice.store, day(today)) else {
                panic!("still open on day {today}")
            };
            assert_eq!(closed, Closed { unread: Unread::Mail });
            is_closed(&alice.store, &store);
        }
    }

    /// SW-061, SW-144: nothing is queued or saved before the closing, and nobody claims
    /// to know what was never opened.
    #[test]
    fn a_message_after_the_limit_closes_the_contact_and_may_have_been_mail() {
        for today in [LIMIT + 1, u32::MAX] {
            for (held, expected) in [(false, Unread::Unknown), (true, Unread::Mail)] {
                for kind in [ContentKind::Mail, ContentKind::Filler] {
                    let (mut alice, mut bruno) = one_confirmed();
                    if held {
                        alice.receives(&bruno.write(&mail(1)));
                    }
                    let (before, late) = (alice.store.clone(), bruno.write(&content(kind, 2)));
                    let (mut store, closing) = alice.receives_late(today, &late);
                    assert!(store == before, "something was saved before the closing");
                    // Not lost by a failed save.
                    store.crash = Some(Crash::Refuses);
                    let Err(failed) = closing.commit(&mut store) else { panic!("disk full") };
                    assert!(store == before);
                    let closed = failed.closing.commit(&mut store).unwrap();
                    assert_eq!(closed, Closed { unread: expected }, "{kind:?}");
                    is_closed(&store, &before);
                }
            }
        }
    }

    /// The process dies before the closing is saved and the clock is corrected. No
    /// ACK_DELETE was queued, so the mail is still there, and is not lost.
    #[test]
    fn a_message_refused_by_a_wrong_clock_can_still_be_received_after_a_crash() {
        let (alice, mut bruno) = one_confirmed();
        let late = bruno.write(&mail(1));
        let (store, closing) = alice.receives_late(LIMIT + 1, &late);
        drop(closing);
        let contact = store.restart();
        let (suite, rng) = (FakeSchedule::default(), FakeRng::new(500));
        let mut alice = Side { suite, store, rng, contact }.pending();
        assert_eq!(alice.store.acks, 1, "that of the reply");
        alice.receives(&late);
        assert_eq!(alice.confirm(TODAY).store.inbox, [bytes(&mail(1))]);
    }

    /// SW-119: only what was held or delivered makes a duplicate.
    #[test]
    fn a_name_used_by_what_was_not_mail_does_not_hide_the_mail() {
        let mut malformed = *mail(1).encode().as_bytes();
        malformed[4_095] = 1;
        for confirmed in [false, true] {
            let (alice, mut bruno) = one_confirmed();
            let mut messages = vec![bruno.send_raw(malformed)];
            for kind in [ContentKind::Reseed, ContentKind::Confirmations, ContentKind::Filler] {
                messages.push(bruno.write(&content(kind, 1)));
            }
            messages.extend([1, 1].map(|number| bruno.write(&mail(number))));
            let store = if confirmed {
                let mut alice = alice.confirm(TODAY);
                for message in &messages {
                    assert!(alice.receive(message).is_ok());
                }
                assert_eq!(alice.store.to_confirm, [1, 1].map(id));
                alice.store
            } else {
                let mut alice = alice;
                messages.iter().for_each(|message| alice.receives(message));
                assert_eq!(alice.store.held, [bytes(&mail(1))]);
                alice.confirm(TODAY).store
            };
            assert_eq!((store.dropped, store.protocol.len(), store.acks), (1, 4, 7));
            assert_eq!(store.inbox, [bytes(&mail(1))]);
        }
    }

    /// A first copy that was not saved is no first copy.
    #[test]
    fn a_mail_that_was_not_saved_is_no_duplicate_when_it_is_sent_again() {
        let (mut alice, mut bruno) = one_confirmed();
        alice.store.crash = Some(Crash::Refuses);
        let lost = alice.receive_at(TODAY, &bruno.write(&mail(1)));
        assert_eq!(lost, Err(ReceiveFailure::NotSaved(DiskFull)));
        alice.receives(&bruno.write(&mail(1)));
        assert_eq!(alice.confirm(TODAY).store.inbox, [bytes(&mail(1))]);
    }

    /// SW-119: with a client of his own, Bruno writes mail already in the reply. In person
    /// it is delivered, and comes out only through the store.
    #[test]
    fn mail_in_the_first_message_in_person_does_not_come_out_past_the_store() {
        let issued = issue(Mode::InPerson);
        let (suite, mut rng) = (FakeSchedule::default(), FakeRng::new(100));
        let mut disk = FakeDisk::default();
        let opened = ReceivedInvitation::open(&suite, &issued.code, Source::Camera, day(TODAY));
        let Ok(Preparation::Ready(replier)) =
            opened.unwrap().prepare(&suite, &mut disk, day(TODAY), &mut rng)
        else {
            panic!("not prepared")
        };
        let card = replier.card(&suite).unwrap().to_vec();
        // His keys, between the 70 bytes of the invitation and the 65 of the card. The
        // third draw is `conf`.
        let saved = disk.record.unwrap();
        let keys = [&[1, 1][..], &saved[2 + 70..saved.len() - 65]].concat();
        let [inv, auth] = [6, 38].map(|at| issued.code[at..at + 32].try_into().unwrap());
        let conf = rng.draws[2].as_slice().try_into().unwrap();
        let block = PublicBlock::parse(issued.offer[32..].try_into().unwrap()).unwrap();
        let reply = Session::reply(
            &suite,
            ReplierKeys::import(&record(&keys)).unwrap(),
            &VerifiedBlock::assume_verified(block, AuthHash::new(auth)),
            OobSecret::new(Zeroizing::new(in_person_secret(&inv, &conf))),
            &mail(1).encode(),
            day(TODAY),
            &mut rng,
        );
        let mut store = FakeStore::default();
        let (_, reply) = reply.ok().unwrap().commit(&mut store).unwrap();
        let (alice, first) = accept(issued, Some(card), reply.as_bytes());
        let alice = alice.confirmed();
        assert_eq!(alice.store.inbox, [bytes(&mail(1))]);
        assert_eq!(alice.store.to_confirm, [id(1)]);
        assert!(first.is_none(), "mail came out past the store");
    }

    /// Once a day after the limit was seen, by any operation, an earlier one is not
    /// believed.
    #[test]
    fn a_clock_that_goes_back_does_not_reopen_a_contact() {
        let late = day(LIMIT + 1);
        let operations: [fn(&mut Side<PendingContact>, SlotDay); 2] = [
            |side, today| {
                let _ = side.contact.filler(&side.suite, &mut side.store, today, &mut side.rng);
            },
            |side, today| {
                let _ = side.contact.deposit_again(&mut side.store, today);
            },
        ];
        for operation in operations {
            let mut alice = both_pending().0.begins(TODAY + 1);
            assert!(alice.filler_at(TODAY).is_ok(), "an earlier day in time is no obstacle");
            operation(&mut alice, late);
            assert!(matches!(alice.filler_at(TODAY), Err(ContactError::Over)));
            let refused = alice.contact.confirm(&mut alice.store, day(TODAY));
            let Err(NotConfirmed { contact, error: ConfirmError::Over }) = refused else {
                panic!("a contact was reopened")
            };
            let begun = contact.new_day(&mut alice.store, day(TODAY));
            assert!(matches!(begun, Ok(DayBegun::Closed(_))));
        }
        let mut alice = both_pending().0;
        let Err(refused) = alice.contact.confirm(&mut alice.store, late) else {
            panic!("confirmed after the limit")
        };
        assert!(refused.contact.confirm(&mut alice.store, day(TODAY)).is_err());
    }

    /// One failed save for every operation: nothing changes, and trying again works.
    #[test]
    fn an_operation_that_is_not_saved_did_not_happen() {
        let (mut alice, mut bruno) = one_confirmed();
        let envelope = bruno.write(&mail(1));
        let (before, store) = (alice.state(), alice.store.clone());
        let refuses = |side: &mut Side<PendingContact>| side.store.crash = Some(Crash::Refuses);
        let same = |side: &mut Side<PendingContact>| {
            assert!(side.state() == before);
            assert!(side.store == store);
        };
        refuses(&mut alice);
        assert_eq!(alice.receive_at(TODAY, &envelope), Err(ReceiveFailure::NotSaved(DiskFull)));
        same(&mut alice);
        refuses(&mut alice);
        assert!(matches!(alice.filler_at(TODAY), Err(ContactError::Store(DiskFull))));
        same(&mut alice);
        refuses(&mut alice);
        let failed = alice.contact.new_day(&mut alice.store, day(TODAY + 1));
        let Err(NewDayError::NotSaved { contact, error: DiskFull }) = failed else {
            panic!("a day began that was not saved")
        };
        alice.contact = contact;
        same(&mut alice);
        refuses(&mut alice);
        let failed = alice.contact.confirm(&mut alice.store, day(TODAY));
        let Err(NotConfirmed { contact, error: ConfirmError::Store(DiskFull) }) = failed else {
            panic!("a confirmation passed that was not saved")
        };
        alice.contact = contact;
        same(&mut alice);
        // It was not received: it is still good, and nothing is unread before it.
        alice.receives(&envelope);
        let alice = alice.confirm(TODAY);
        assert_eq!(alice.store.inbox, [bytes(&mail(1))]);
    }

    #[test]
    fn an_operation_of_a_confirmed_contact_that_is_not_saved_did_not_happen() {
        let (mut alice, mut bruno) = both_confirmed();
        let envelope = bruno.write(&mail(1));
        let (before, store) = (alice.state(), alice.store.clone());
        alice.store.crash = Some(Crash::Refuses);
        assert!(matches!(alice.receive(&envelope), Err(ReceiveFailure::NotSaved(DiskFull))));
        alice.store.crash = Some(Crash::Refuses);
        let mail = mail(2);
        let sent = alice.contact.write(&alice.suite, &mut alice.store, &mail, &mut alice.rng);
        assert!(matches!(sent, Err(ContactError::Store(DiskFull))));
        alice.store.crash = Some(Crash::Refuses);
        assert_eq!(alice.contact.new_day(&mut alice.store, day(TODAY + 1)), Err(DiskFull));
        assert!(alice.state() == before);
        assert!(alice.store == store);
        alice.receives_mail(&envelope);
        assert_eq!(alice.store.inbox, [bytes(&super::mail(1))]);
    }

    /// SW-144: by either way, what is left can only be closed, and still knows whether
    /// mail was held.
    #[test]
    fn a_closing_that_is_not_saved_is_committed_again_until_it_is() {
        type Close = fn(PendingContact, &mut FakeContacts) -> Closing;
        let closings: [Close; 2] = [
            |contact, store| match contact.differs(store) {
                Err(NotClosed { closing, error: DiskFull }) => closing,
                Ok(_) => panic!("closed on a full disk"),
            },
            |contact, store| match contact.new_day(store, day(LIMIT + 1)) {
                Err(NewDayError::NotClosed { closing, error: DiskFull }) => closing,
                _ => panic!("closed on a full disk"),
            },
        ];
        for close in closings {
            let (mut alice, mut bruno) = one_confirmed();
            alice.receives(&bruno.write(&mail(1)));
            let before = alice.store.clone();
            let mut store = alice.store;
            store.crash = Some(Crash::Refuses);
            let mut closing = close(alice.contact, &mut store);
            for _ in 0..2 {
                assert!(store == before);
                store.crash = Some(Crash::Refuses);
                let Err(failed) = closing.commit(&mut store) else { panic!("closed, disk full") };
                closing = failed.closing;
            }
            assert_eq!(closing.commit(&mut store).unwrap(), Closed { unread: Unread::Mail });
            is_closed(&store, &before);
        }
    }

    /// The process dies around the transaction. What a restart finds is one of the two
    /// states, whole.
    #[test]
    fn a_crash_at_any_commit_leaves_the_state_before_or_the_state_after() {
        type Operation = fn(PendingContact, &mut FakeContacts, &[u8]);
        let operations: [(Operation, Kind); 6] = [
            (
                |contact, store, message| {
                    let suite = FakeSchedule::default();
                    assert!(contact.receive(&suite, store, message, day(TODAY)).is_ok());
                },
                Kind::Received,
            ),
            (
                |mut contact, store, _| {
                    let (suite, mut rng) = (FakeSchedule::default(), FakeRng::new(600));
                    contact.filler(&suite, store, day(TODAY), &mut rng).unwrap();
                },
                Kind::Sent,
            ),
            (
                |contact, store, _| {
                    let begun = contact.new_day(store, day(TODAY + 1));
                    assert!(matches!(begun, Ok(DayBegun::Pending(_))));
                },
                Kind::NewDay,
            ),
            (
                |contact, store, _| assert!(contact.confirm(store, day(TODAY)).is_ok()),
                Kind::Confirmed,
            ),
            (|contact, store, _| assert!(contact.differs(store).is_ok()), Kind::Closed),
            (
                |contact, store, _| {
                    let begun = contact.new_day(store, day(LIMIT + 1));
                    assert!(matches!(begun, Ok(DayBegun::Closed(_))));
                },
                Kind::Closed,
            ),
        ];
        let (mut alice, mut bruno) = one_confirmed();
        alice.receives(&bruno.write(&mail(1)));
        let (before, message) = (alice.store, bruno.write(&mail(2)));
        let loaded = || match before.restart() {
            Opened::Pending(contact) => contact,
            Opened::Confirmed(_) => panic!("a restart confirmed a contact"),
        };
        for (operation, kind) in operations {
            let mut after = before.clone();
            operation(loaded(), &mut after, &message);
            assert_eq!(after.commits.last(), Some(&kind));
            for (crash, expected) in [(Crash::DiesBefore, &before), (Crash::DiesAfter, &after)] {
                let mut store = FakeContacts { crash: Some(crash), ..before.clone() };
                let died = catch_unwind(AssertUnwindSafe(|| {
                    operation(loaded(), &mut store, &message);
                }));
                assert!(died.is_err_and(|died| died.is::<Died>()), "{kind:?}: no crash");
                assert!(store == *expected, "{kind:?} {crash:?}: neither before nor after");
            }
        }
    }

    /// The first transaction of each side: the invitation, then the contact.
    #[test]
    fn a_crash_while_a_contact_is_born_leaves_all_of_it_or_nothing() {
        for mode in [Mode::Remote, Mode::InPerson] {
            for (crash, born) in [(Crash::DiesBefore, false), (Crash::DiesAfter, true)] {
                let issued = issue(mode);
                let (bruno, card) = answer(&issued, 100);
                let reply = bruno.store.outbox[0].clone();
                let suite = FakeSchedule::default();
                let mut invitation = issued.invitation;
                if let Some(card) = card {
                    let mut disk = FakeDisk::default();
                    let scanned =
                        invitation.scan(&suite, &mut disk, &card, Source::Camera, day(TODAY));
                    let Ok(Scanned::Ready(scanned)) = scanned else { panic!("card refused") };
                    invitation = scanned;
                }
                let accepted = invitation.accept(&suite, &reply, day(TODAY)).ok().unwrap();
                let mut store = FakeContacts { crash: Some(crash), ..FakeContacts::default() };
                let died = catch_unwind(AssertUnwindSafe(|| {
                    let _ = accepted.commit(&mut store);
                }));
                assert!(died.is_err_and(|died| died.is::<Died>()));
                assert_eq!((store.record.is_some(), store.flows.is_some()), (born, born));
                assert_eq!((store.acks, store.protocol.len()), (born.into(), born.into()));
                if born {
                    let pending = matches!(store.restart(), Opened::Pending(_));
                    assert_eq!(pending, mode == Mode::Remote);
                }
            }
        }
    }

    /// SW-143: no bit of the head turns a pending contact into a confirmed one.
    #[test]
    fn a_pending_record_never_comes_back_confirmed() {
        let (alice, bruno) = one_confirmed();
        let saved = alice.store.record.unwrap();
        assert_eq!(saved[..PENDING_HEAD], [1, 7, 0, 0, 0, 0, LIMIT as u8, 0]);
        for bit in 0..PENDING_HEAD * 8 {
            let mut forged = saved.clone();
            forged[bit / 8] ^= 1 << (bit % 8);
            match Opened::import(&record(&forged)) {
                Err(CorruptRecord) => {}
                Ok(Opened::Pending(_)) => assert!(bit >= 6 * 8, "bit {bit}: not noticed"),
                Ok(Opened::Confirmed(_)) => panic!("bit {bit} confirmed a contact"),
            }
        }
        for status in 1..=0xff {
            let mut forged = saved.clone();
            forged[2] = status;
            assert!(Opened::import(&record(&forged)).is_err(), "status {status}");
        }
        // Nor the other way round.
        let mut confirmed = bruno.store.record.unwrap();
        assert_eq!(confirmed[..CONFIRMED_HEAD], [1, 7, 1]);
        confirmed[2] = 0;
        assert!(Opened::import(&record(&confirmed)).is_err());
    }

    /// SW-144: from the day of the session to 45 days later, `D0` to the limit.
    #[test]
    fn a_limit_that_no_contact_can_have_is_refused() {
        let alice = both_pending().0.begins(TODAY + 3);
        let saved = alice.store.record.unwrap();
        let today = TODAY + 3;
        for (limit, possible) in [
            (0, false),
            (today - 1, false),
            (today, true),
            (LIMIT, true),
            (today + 45, true),
            (today + 46, false),
            (u32::MAX, false),
        ] {
            let mut forged = saved.clone();
            forged[3..7].copy_from_slice(&limit.to_be_bytes());
            let read = Opened::import(&record(&forged));
            assert_eq!(read.is_ok(), possible, "limit {limit}");
        }
    }

    #[test]
    fn a_record_that_is_not_whole_or_not_of_a_contact_is_refused() {
        let (alice, bruno) = one_confirmed();
        for (side, head) in [(alice.store, PENDING_HEAD), (bruno.store, CONFIRMED_HEAD)] {
            let saved = side.record.unwrap();
            for len in (0..head + 40).chain([saved.len() - 1]) {
                assert!(Opened::import(&record(&saved[..len])).is_err(), "{len} bytes");
            }
            assert!(Opened::import(&record(&[&saved[..], &[0]].concat())).is_err());
            // The session inside it, alone, is not a contact, nor the contact a session.
            assert!(Session::import(&record(&saved[head..])).is_ok());
            assert!(Opened::import(&record(&saved[head..])).is_err());
            assert!(Session::import(&record(&saved)).is_err());
        }
    }

    /// SW-061, SW-124: whichever derivation fails, the message is not refused. Deleting its
    /// blob would lose it, because it opens at the next try. A forged one is refused.
    #[test]
    fn a_message_that_a_library_did_not_open_is_not_refused_and_opens_on_retry() {
        let failure = Err(ReceiveFailure::Suite(SuiteFailure));
        let refusal = Err(ReceiveFailure::Refused(Refusal::Diverged));
        let forged = |envelope: &[u8]| {
            let mut forged = envelope.to_vec();
            forged[5_839] ^= 1;
            forged
        };
        let (mut alice, mut bruno) = one_confirmed();
        let envelope = bruno.write(&mail(1));
        let (before, store, mut failures) = (alice.state(), alice.store.clone(), 0);
        loop {
            alice.suite.session.fail_at(failures);
            let received = alice.receive_at(TODAY, &envelope);
            if received.is_ok() {
                break;
            }
            assert_eq!(received, failure, "derivation {failures}");
            assert!(alice.state() == before && alice.store == store);
            assert_eq!(alice.receive_at(TODAY, &forged(&envelope)), refusal);
            failures += 1;
        }
        assert!(failures > 2 && alice.suite.session.stop_failing());
        assert_eq!(alice.store.held, [bytes(&mail(1))]);

        let (mut carla, mut dario) = both_confirmed();
        let envelope = dario.write(&mail(1));
        let (before, store, mut failures) = (carla.state(), carla.store.clone(), 0);
        loop {
            carla.suite.session.fail_at(failures);
            let received = carla.receive(&envelope).map(|content| assert!(content.is_none()));
            if received.is_ok() {
                break;
            }
            assert_eq!(received, failure, "derivation {failures}");
            assert!(carla.state() == before && carla.store == store);
            let refused = carla.receive(&forged(&envelope)).map(|_| ());
            assert_eq!(refused, refusal);
            failures += 1;
        }
        assert!(failures > 2 && carla.suite.session.stop_failing());
        assert_eq!(carla.store.inbox, [bytes(&mail(1))]);
    }

    /// Whichever derivation fails, nothing changes and nothing is saved.
    #[test]
    fn a_library_that_fails_leaves_the_contact_as_it_was() {
        let (mut alice, mut bruno) = one_confirmed();
        let envelope = bruno.write(&mail(1));
        let (before, store) = (alice.state(), alice.store.clone());
        alice.suite.session.fail_at(0);
        let failed = alice.filler_at(TODAY);
        assert!(matches!(failed, Err(ContactError::Session(SendError::Suite(SuiteFailure)))));
        alice.suite.broken.set(true);
        assert_eq!(alice.contact.safety_code(&alice.suite), Err(SuiteFailure));
        assert!(alice.state() == before);
        assert!(alice.store == store);
        alice.receives(&envelope);
    }

    /// Trap R03. Nor does it announce held mail before the contact is closed.
    #[test]
    fn debug_output_says_nothing_of_the_contact() {
        let (mut alice, mut bruno) = one_confirmed();
        alice.receives(&bruno.write(&mail(1)));
        let received = |contact: PendingContact, store: &mut FakeContacts, today| {
            contact.receive(&FakeSchedule::default(), store, &[1], day(today)).err().unwrap()
        };
        let failed = received(alice.contact, &mut alice.store, TODAY);
        assert_eq!(format!("{failed:?}"), "Refused { error: Diverged, .. }");
        let late = both_pending().0;
        let failed = NotReceived::Suite::<DiskFull> { contact: late.contact, error: SuiteFailure };
        assert_eq!(format!("{failed:?}"), "Suite { error: SuiteFailure, .. }");
        let late = both_pending().0;
        let failed = received(late.contact, &mut alice.store.clone(), LIMIT + 1);
        assert_eq!(format!("{failed:?}"), "Over");
        let Opened::Pending(contact) = alice.store.restart() else { panic!("confirmed") };
        alice.contact = contact;
        alice.store.crash = Some(Crash::Refuses);
        let failed = alice.contact.confirm(&mut alice.store, day(TODAY)).err().unwrap();
        assert_eq!(format!("{failed:?}"), "NotConfirmed { error: Store(DiskFull), .. }");
        alice.store.crash = Some(Crash::Refuses);
        let failed = failed.contact.new_day(&mut alice.store, day(TODAY + 1)).err().unwrap();
        assert_eq!(format!("{failed:?}"), "NotSaved { error: DiskFull, .. }");
        let NewDayError::NotSaved { contact, .. } = failed else { panic!("not the same day") };
        alice.store.crash = Some(Crash::Refuses);
        let failed = contact.differs(&mut alice.store).err().unwrap();
        assert_eq!(format!("{failed:?}"), "NotClosed { error: DiskFull, .. }");
    }
}
