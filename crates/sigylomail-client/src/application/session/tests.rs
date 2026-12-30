//! The session with doubles, against the rules of RFC 0003. The rows of its §15
//! are here, except the vectors: those are in `sigylowire-crypto`.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::{
    collections::{HashMap, HashSet},
    panic::{AssertUnwindSafe, catch_unwind},
};

use sigylowire_core::SlotDay;
use zeroize::Zeroizing;

use super::{
    AuthHash, CorruptRecord, DhPublic, InvitationKeys, KemPublic, OobSecret, Plaintext,
    PublicBlock, ReceiveError, Record, Refusal, ReplierKeys, ReplyError, Role, SendError, Session,
    SuiteFailure, VerifiedBlock,
    fakes::{
        Broken, ByHand, Crash, Event, FakeRng, FakeStore, FakeSuite, Key, Kind, LOW_ORDER,
        RootStep, Thief, chains, decrypted, derivations, dh_public, dh_shared, kem_shared,
        not_canonical, root_context, roots, transcript,
    },
};

const OOB: Key = [0x0b; 32];
const AUTH: Key = [0x0a; 32];
/// The invitation is made the day before the reply.
const MADE: u32 = 99;
const START: u32 = 100;

const DIVERGED: Refusal = Refusal::Diverged;
const DUPLICATE: Refusal = Refusal::Duplicate { deposit_again: false };
const DEPOSIT_AGAIN: Refusal = Refusal::Duplicate { deposit_again: true };

type Wire = Vec<u8>;

fn day(number: u32) -> SlotDay {
    SlotDay::new(number)
}

/// A different plaintext for every number.
fn text(number: u32) -> [u8; 4_096] {
    std::array::from_fn(|i| number.to_be_bytes()[i % 4] ^ (i / 4) as u8)
}

fn plaintext(number: u32) -> Plaintext {
    Plaintext::new(Zeroizing::new(text(number)))
}

fn record(bytes: &[u8]) -> Record {
    Record::new(Zeroizing::new(bytes.into()))
}

fn contains(bytes: &[u8], piece: &[u8]) -> bool {
    bytes.windows(piece.len()).any(|window| window == piece)
}

fn number_at(wire: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(wire[at..at + 4].try_into().unwrap())
}

fn step_of(wire: &[u8]) -> u32 {
    number_at(wire, 4)
}

fn pn_of(wire: &[u8]) -> u32 {
    number_at(wire, 8)
}

fn n_of(wire: &[u8]) -> u32 {
    number_at(wire, 12)
}

fn ratchet_of(wire: &[u8]) -> Key {
    wire[48..80].try_into().unwrap()
}

fn kem_of(wire: &[u8]) -> [u8; 1_632] {
    wire[80..1_712].try_into().unwrap()
}

fn flipped(wire: &[u8], bit: usize) -> Wire {
    let mut wire = wire.to_vec();
    wire[bit / 8] ^= 1 << (bit % 8);
    wire
}

/// One side of a conversation, with everything that surrounds its session.
struct Client {
    suite: FakeSuite,
    rng: FakeRng,
    store: FakeStore,
    session: Session,
}

impl Client {
    fn try_send(&mut self, number: u32) -> Result<Wire, SendError> {
        let outgoing = self.session.send(&self.suite, &plaintext(number), &mut self.rng)?;
        let envelope = outgoing.commit(&mut self.store).unwrap();
        Ok(envelope.as_bytes().to_vec())
    }

    fn send(&mut self, number: u32) -> Wire {
        self.try_send(number).unwrap()
    }

    fn send_many(&mut self, count: u32) -> Vec<Wire> {
        (0..count).map(|number| self.send(number)).collect()
    }

    fn try_receive(&mut self, wire: &[u8]) -> Result<[u8; 4_096], ReceiveError> {
        let incoming = self.session.receive(&self.suite, wire)?;
        Ok(*incoming.commit(&mut self.store).unwrap().as_bytes())
    }

    /// Receives the message with this number.
    fn receive(&mut self, wire: &[u8], number: u32) {
        let received = self.try_receive(wire).unwrap();
        assert!(received == text(number), "another plaintext than number {number}");
    }

    /// Checks that `wire` is refused for this reason and that nothing changed.
    /// Returns what the attempt cost.
    fn refuses(&mut self, wire: &[u8], expected: Refusal) -> Vec<Event> {
        let (state, commits) = (self.state(), self.store.commits.len());
        let mark = self.suite.mark();
        let outcome = self.try_receive(wire).err();
        assert_eq!(outcome, Some(ReceiveError::Refused(expected)));
        assert!(self.state() == state, "a refusal changed the state");
        assert_eq!(self.store.commits.len(), commits);
        self.suite.since(mark)
    }

    /// As [`refuses`](Self::refuses), before any derivation.
    fn refuses_for_free(&mut self, wire: &[u8], expected: Refusal) {
        assert_eq!(derivations(&self.refuses(wire, expected)), 0);
    }

    fn deposit_again(&mut self) -> Option<Wire> {
        let outgoing = self.session.deposit_again()?;
        Some(outgoing.commit(&mut self.store).unwrap().as_bytes().to_vec())
    }

    fn new_day(&mut self, number: u32) {
        self.session.new_day(day(number), &mut self.store).unwrap();
    }

    fn state(&self) -> Vec<u8> {
        self.session.export().as_bytes().to_vec()
    }

    /// The process ends and starts again from what it saved.
    fn restart(&mut self) {
        self.session = Session::import(&record(&self.store.state)).unwrap();
    }

    /// Another machine that starts from this disk and draws the same randomness.
    fn copy(&self) -> Self {
        Self {
            suite: FakeSuite::default(),
            rng: self.rng.clone(),
            store: self.store.clone(),
            session: Session::import(&record(&self.store.state)).unwrap(),
        }
    }
}

/// The two sides before the inviter has read anything.
struct Meeting {
    invitation: InvitationKeys,
    alice_suite: FakeSuite,
    bruno: Client,
    /// Envelope 0 of step 0, with text 0.
    first: Wire,
}

impl Meeting {
    fn new() -> Self {
        let alice_suite = FakeSuite::default();
        let invitation = InvitationKeys::generate(&alice_suite, day(MADE), &mut FakeRng::new(1));
        let suite = FakeSuite::default();
        let mut rng = FakeRng::new(2);
        let keys = ReplierKeys::generate(&suite, &mut rng);
        let block = verified(invitation.block());
        let new = Session::reply(&suite, keys, &block, oob(), &plaintext(0), day(START), &mut rng);
        let mut store = FakeStore::default();
        let (session, first) = new.unwrap().commit(&mut store).unwrap();
        let first = first.as_bytes().to_vec();
        Self { invitation, alice_suite, bruno: Client { suite, rng, store, session }, first }
    }

    /// The keys of the invitation, read again from where they are saved.
    fn keys(&self) -> InvitationKeys {
        InvitationKeys::import(&self.invitation.export()).unwrap()
    }

    fn try_accept(&self, wire: &[u8]) -> Result<Client, ReceiveError> {
        let suite = self.alice_suite.clone();
        let new = Session::accept(&suite, self.keys(), &auth(), &oob(), wire, day(START)).map_err(
            |refused| {
                let keys = refused.keys.export();
                assert!(keys.as_bytes() == self.invitation.export().as_bytes());
                refused.error
            },
        )?;
        let mut store = FakeStore::default();
        let (session, received) = new.commit(&mut store).unwrap();
        assert!(*received.as_bytes() == *store.inbox[0]);
        Ok(Client { suite, rng: FakeRng::new(3), store, session })
    }

    fn accept(&self, wire: &[u8]) -> Client {
        self.try_accept(wire).unwrap()
    }

    fn refuses(&self, wire: &[u8]) -> Vec<Event> {
        let mark = self.alice_suite.mark();
        let outcome = self.try_accept(wire).err();
        assert_eq!(outcome, Some(ReceiveError::Refused(DIVERGED)));
        self.alice_suite.since(mark)
    }

    fn th(&self) -> Key {
        *self.bruno.session.transcript_hash().as_bytes()
    }
}

fn oob() -> OobSecret {
    OobSecret::new(Zeroizing::new(OOB))
}

fn auth() -> AuthHash {
    AuthHash::new(AUTH)
}

fn verified(block: &PublicBlock) -> VerifiedBlock {
    VerifiedBlock::assume_verified(block.clone(), auth())
}

/// Two sides that talk in turn. Message 0 of every step up to `step` has arrived,
/// so the sender of the next step is "to be opened".
struct Talk {
    alice: Client,
    bruno: Client,
    /// Message 0 of every step.
    firsts: Vec<Wire>,
}

impl Talk {
    fn up_to(step: u32) -> Self {
        let meeting = Meeting::new();
        let alice = meeting.accept(&meeting.first);
        let mut talk = Self { alice, bruno: meeting.bruno, firsts: vec![meeting.first] };
        (1..=step).for_each(|_| talk.pass());
        talk
    }

    fn step(&self) -> u32 {
        self.firsts.len() as u32 - 1
    }

    /// The side that sends `step`, and the other one.
    fn sides(&mut self, step: u32) -> (&mut Client, &mut Client) {
        if step.is_multiple_of(2) {
            (&mut self.bruno, &mut self.alice)
        } else {
            (&mut self.alice, &mut self.bruno)
        }
    }

    /// Opens the next step and delivers its first message.
    fn pass(&mut self) {
        let wire = self.open();
        let step = step_of(&wire);
        self.sides(step).1.receive(&wire, step);
    }

    /// Opens the next step. Its first message does not arrive.
    fn open(&mut self) -> Wire {
        let step = self.step() + 1;
        let wire = self.sides(step).0.send(step);
        assert_eq!((step_of(&wire), n_of(&wire)), (step, 0));
        self.firsts.push(wire.clone());
        wire
    }

    /// Alice opens her next step, whatever step it is, and Bruno receives it.
    fn pass_from_alice(&mut self) {
        let wire = self.alice.send(50);
        self.bruno.receive(&wire, 50);
    }

    fn th(&self) -> Key {
        *self.alice.session.transcript_hash().as_bytes()
    }

    fn events(&self) -> Vec<Event> {
        [self.alice.suite.events(), self.bruno.suite.events()].concat()
    }

    /// `(RK', CK_s)` as they came out of the root step `step`.
    fn root_of(&self, step: u32) -> (Key, Key) {
        find_root(&self.events(), step)
    }

    /// The next step, written by a sender who knows every key and chooses the
    /// ratchet key and the field `kem`.
    fn forge(&self, ratchet: &Key, kem: &[u8; 1_632], ss: Option<Key>, pn: u32) -> Wire {
        let step = self.step() + 1;
        let previous = ratchet_of(&self.firsts[self.step() as usize]);
        let root = RootStep {
            root: self.root_of(self.step()).0,
            // A key that contributes nothing gives zeros to whoever does not check.
            dh: dh_shared(ratchet, &previous).unwrap_or_default(),
            ss,
            th: self.th(),
            step,
            ratchet: dh_public(ratchet),
            previous,
            kem,
        };
        let (_, chain_key) = root.derive();
        let ratchet = root.ratchet;
        ByHand { chain_key, th: self.th(), step, pn, n: 0, ratchet, kem, text: &text(7) }.seal()
    }
}

fn find_root(events: &[Event], wanted: u32) -> (Key, Key) {
    events
        .iter()
        .find_map(|event| match event {
            Event::Root { step, root, chain, .. } if *step == wanted => Some((*root, *chain)),
            _ => None,
        })
        .unwrap()
}

/// The message key of an envelope, as its sender derived it.
fn message_key(sender: &Client, wire: &[u8]) -> Key {
    sender
        .suite
        .events()
        .into_iter()
        .find_map(|event| match event {
            Event::Keys { key, fresh } if fresh == wire[16..48] => Some(key),
            _ => None,
        })
        .unwrap()
}

/// SW-115 and SW-118: no `(ke, km)` encrypts two different plaintexts.
fn assert_single_use(suites: &[&FakeSuite]) {
    let mut texts = HashMap::new();
    let mut seals = 0;
    for event in suites.iter().flat_map(|suite| suite.events()) {
        if let Event::Seal { keys, text } = event {
            seals += 1;
            assert_eq!(*texts.entry(keys).or_insert(text), text, "one key pair, two plaintexts");
        }
    }
    assert!(seals > 1, "nothing to compare");
}

/// Runs an operation that ends with the death of the process.
fn dies<T>(operation: impl FnOnce() -> T) {
    let outcome = catch_unwind(AssertUnwindSafe(|| drop(operation())));
    assert!(outcome.is_err_and(|death| death.is::<super::fakes::Died>()));
}

mod handshake {
    use super::*;

    #[test]
    fn a_reply_opens_a_session_at_the_inviter() {
        let meeting = Meeting::new();
        let alice = meeting.accept(&meeting.first);
        let bruno = &meeting.bruno;
        assert_eq!((alice.session.role(), bruno.session.role()), (Role::Inviter, Role::Replier));
        assert_eq!(alice.session.transcript_hash(), bruno.session.transcript_hash());
        assert!(alice.store.inbox == [text(0)]);
        assert_eq!(alice.store.commits, [Kind::Accepted]);
        assert_eq!(bruno.store.commits, [Kind::Replied]);
        assert!(bruno.store.outbox == [&meeting.first[..]]);
        assert_eq!((alice.session.today(), bruno.session.today()), (day(START), day(START)));
    }

    /// SW-111: the three agreements in the order of `ikm`, `th` over the bytes of
    /// the text, and the same outputs on both sides.
    #[test]
    fn both_sides_derive_the_handshake_from_the_same_inputs() {
        let meeting = Meeting::new();
        let made = meeting.alice_suite.take_events();
        let alice = meeting.accept(&meeting.first);
        let secrets = |events: &[Event]| -> Vec<Key> {
            let secret = |event: &Event| match event {
                Event::GenerateDh { secret } => Some(*secret),
                _ => None,
            };
            events.iter().filter_map(secret).collect()
        };
        let bruno_events = meeting.bruno.suite.events();
        let (ours, theirs) = (secrets(&made), secrets(&bruno_events));
        let ([ik_a, pk_a], [ik_b, ek_b, _]) = (&ours[..], &theirs[..]) else {
            panic!("other keys than IK_A, PK_A and IK_B, EK_B, R_0");
        };
        let handshake = |events: &[Event]| {
            let found = events.iter().find(|event| matches!(event, Event::Handshake { .. }));
            found.cloned().unwrap()
        };
        let Event::Handshake { oob, dh, ss, flow_seed, .. } = handshake(&bruno_events) else {
            panic!();
        };
        let agreement = |a: &Key, b: &Key| dh_shared(a, &dh_public(b)).unwrap();
        assert_eq!(oob, OOB);
        assert_eq!(dh, [agreement(ik_b, pk_a), agreement(ek_b, ik_a), agreement(ek_b, pk_a)]);
        let kem = kem_of(&meeting.first);
        assert_eq!(kem[..32], dh_public(ik_b));
        assert_eq!(kem[32..64], dh_public(ek_b));
        let block = meeting.invitation.block();
        assert_eq!(ss, kem_shared(block.kem().as_bytes(), kem[64..].try_into().unwrap()));
        let th = transcript(&AUTH, &block.encode()[..], &kem);
        assert_eq!(meeting.th(), th);
        assert_eq!(handshake(&alice.suite.events()), handshake(&bruno_events));
        assert_eq!(alice.store.flows, Some((th, flow_seed)));
        assert_eq!(meeting.bruno.store.flows, Some((th, flow_seed)));
    }

    /// SW-112 and SW-138. The search is not vain: it finds the root key.
    #[test]
    fn the_secrets_of_the_handshake_are_in_no_saved_state() {
        let meeting = Meeting::new();
        let alice = meeting.accept(&meeting.first);
        for client in [&alice, &meeting.bruno] {
            let events = client.suite.events();
            for state in [&client.store.state, &client.state()] {
                assert!(contains(state, &find_root(&events, 0).0), "no root key in the state");
                assert!(!contains(state, &OOB));
                let handshake = events.iter().find_map(|event| match event {
                    Event::Handshake { dh, ss, root, .. } => {
                        Some([&dh[..], &[*ss, *root]].concat())
                    }
                    _ => None,
                });
                for secret in handshake.unwrap() {
                    assert!(!contains(state, &secret));
                }
            }
        }
        // The private halves: all of Alice's, and IK_B and EK_B but not R_0.
        let generated = |client: &Client| -> Vec<Key> {
            let secret = |event| match event {
                Event::GenerateDh { secret } => Some(secret),
                _ => None,
            };
            client.suite.events().into_iter().filter_map(secret).collect()
        };
        let [ik_b, ek_b, r_0] = generated(&meeting.bruno)[..] else { panic!() };
        assert!(contains(&meeting.bruno.store.state, &r_0));
        assert!(![ik_b, ek_b].iter().any(|key| contains(&meeting.bruno.store.state, key)));
        assert!(!generated(&alice).iter().any(|key| contains(&alice.store.state, key)));
        for event in alice.suite.events() {
            if let Event::GenerateKem { seed } = event {
                assert!(!contains(&alice.store.state, &seed[..32]));
                assert!(!contains(&alice.store.state, &seed[32..]));
            }
        }
    }

    /// The order that lets a test, or a vector, reproduce every byte.
    #[test]
    fn randomness_is_drawn_in_the_declared_order() {
        let mut rng = FakeRng::new(9);
        let suite = FakeSuite::default();
        let invitation = InvitationKeys::generate(&suite, day(MADE), &mut rng);
        assert_eq!(rng.sizes_from(0), [32, 32, 64]);
        let public = |draw: &Vec<u8>| DhPublic::new(dh_public(&draw[..].try_into().unwrap()));
        assert_eq!(invitation.block().identity(), &public(&rng.draws[0]));
        assert_eq!(invitation.block().prekey(), &public(&rng.draws[1]));

        let mut rng = FakeRng::new(10);
        let keys = ReplierKeys::generate(&suite, &mut rng);
        assert_eq!(rng.sizes_from(0), [32, 32]);
        assert_eq!(keys.identity(), &public(&rng.draws[0]));
        assert_eq!(keys.ephemeral(), &public(&rng.draws[1]));

        let mut talk = Talk::up_to(0);
        // IK_B, EK_B; then the encapsulation, R_0, rnd.
        assert_eq!(talk.bruno.rng.sizes_from(0), [32; 5]);
        assert_eq!(ratchet_of(&talk.firsts[0]), *public(&talk.bruno.rng.draws[3]).as_bytes());
        // R_1, the seed, rnd; then only rnd.
        talk.pass();
        talk.alice.send(8);
        assert_eq!(talk.alice.rng.sizes_from(0), [32, 64, 32, 32]);
        assert_eq!(ratchet_of(&talk.firsts[1]), *public(&talk.alice.rng.draws[0]).as_bytes());
        // R_2, the encapsulation, rnd.
        talk.pass();
        assert_eq!(talk.bruno.rng.sizes_from(5), [32; 3]);
        assert_eq!(ratchet_of(&talk.firsts[2]), *public(&talk.bruno.rng.draws[5]).as_bytes());
    }

    #[test]
    fn keys_saved_before_the_handshake_give_the_same_session() {
        let suite = FakeSuite::default();
        let invitation = InvitationKeys::generate(&suite, day(MADE), &mut FakeRng::new(1));
        let again = InvitationKeys::import(&record(invitation.export().as_bytes())).unwrap();
        assert_eq!(again.block(), invitation.block());
        let keys = ReplierKeys::generate(&suite, &mut FakeRng::new(2));
        let restored = ReplierKeys::import(&record(keys.export().as_bytes())).unwrap();
        assert_eq!(restored.identity(), keys.identity());
        assert_eq!(restored.ephemeral(), keys.ephemeral());

        let block = verified(again.block());
        let mut rng = FakeRng::new(4);
        let reply =
            Session::reply(&suite, restored, &block, oob(), &plaintext(1), day(START), &mut rng);
        let (bruno, first) = reply.unwrap().commit(&mut FakeStore::default()).unwrap();
        let accepted =
            Session::accept(&suite, again, &auth(), &oob(), &first.as_bytes()[..], day(START));
        let (alice, received) = accepted.unwrap().commit(&mut FakeStore::default()).unwrap();
        assert!(*received.as_bytes() == text(1));
        assert_eq!(alice.transcript_hash(), bruno.transcript_hash());
        // The day on which the invitation was made survives too (SW-129).
        assert_eq!(alice.recovery_day(), day(MADE));
    }

    /// Any message of step 0 serves to open the session (SW-125).
    #[test]
    fn the_first_message_to_arrive_need_not_be_the_first_sent() {
        let mut meeting = Meeting::new();
        let later = [meeting.bruno.send(1), meeting.bruno.send(2)];
        let mut alice = meeting.accept(&later[1]);
        assert!(alice.store.inbox == [text(2)]);
        alice.receive(&meeting.first, 0);
        alice.receive(&later[0], 1);
    }

    mod adversary {
        use super::*;

        fn replies_to(block: &PublicBlock) -> (Result<(), ReplyError>, Vec<Event>, usize) {
            let suite = FakeSuite::default();
            let keys = ReplierKeys::generate(&suite, &mut FakeRng::new(2));
            suite.take_events();
            let mut rng = FakeRng::new(3);
            let (block, today) = (verified(block), day(START));
            let reply = Session::reply(&suite, keys, &block, oob(), &plaintext(0), today, &mut rng);
            (reply.map(drop), suite.take_events(), rng.draws.len())
        }

        /// SW-110.
        #[test]
        fn a_block_with_a_non_canonical_kem_key_is_never_used() {
            let meeting = Meeting::new();
            let genuine = meeting.invitation.block();
            let kem = KemPublic::new(not_canonical(*genuine.kem().as_bytes()));
            let block = PublicBlock::new(genuine.identity().clone(), genuine.prekey().clone(), kem);
            let (outcome, events, draws) = replies_to(&block);
            assert_eq!(outcome, Err(ReplyError::InvalidBlock));
            assert_eq!(derivations(&events), 0, "{events:?}");
            assert_eq!(draws, 0);
        }

        /// SW-111. The API has no other name for it than an invalid block.
        #[test]
        fn a_block_whose_x25519_keys_contribute_nothing_gives_no_session() {
            let meeting = Meeting::new();
            let genuine = meeting.invitation.block();
            for low in LOW_ORDER.map(DhPublic::new) {
                let (ik, pk, ek) = (genuine.identity(), genuine.prekey(), genuine.kem());
                for block in [
                    PublicBlock::new(low.clone(), pk.clone(), ek.clone()),
                    PublicBlock::new(ik.clone(), low.clone(), ek.clone()),
                ] {
                    let (outcome, events, _) = replies_to(&block);
                    assert_eq!(outcome, Err(ReplyError::InvalidBlock));
                    assert!(!events.iter().any(|event| matches!(event, Event::Handshake { .. })));
                }
            }
        }

        /// SW-111, SW-125.
        #[test]
        fn a_reply_whose_x25519_keys_contribute_nothing_is_refused() {
            let meeting = Meeting::new();
            for low in LOW_ORDER {
                // IK_B, EK_B, R_0.
                for at in [80, 112, 48] {
                    let mut wire = meeting.first.clone();
                    wire[at..at + 32].copy_from_slice(&low);
                    let events = meeting.refuses(&wire);
                    let nothing =
                        |event: &Event| matches!(event, Event::Agree { shared: None, .. });
                    assert!(events.iter().any(nothing));
                    assert_eq!(roots(&events), 0);
                }
            }
            meeting.accept(&meeting.first);
        }

        /// SW-125. What the invitation still holds does not change, and the good
        /// message is then accepted.
        #[test]
        fn a_first_message_with_a_wrong_tag_leaves_the_invitation_as_it_was() {
            let meeting = Meeting::new();
            let before = meeting.invitation.export().as_bytes().to_vec();
            let events = meeting.refuses(&flipped(&meeting.first, 5_808 * 8));
            assert_eq!(roots(&events), 1);
            assert!(meeting.invitation.export().as_bytes() == before);
            assert!(meeting.accept(&meeting.first).store.inbox == [text(0)]);
        }

        /// SW-111, trap D18: `oob_secret` and `auth_hash` both enter the keys.
        #[test]
        fn another_oob_secret_or_another_auth_hash_opens_nothing() {
            let meeting = Meeting::new();
            let accept = |auth: Key, oob: Key| {
                let (auth, oob) = (AuthHash::new(auth), OobSecret::new(Zeroizing::new(oob)));
                let (suite, keys) = (&meeting.alice_suite, meeting.keys());
                let new = Session::accept(suite, keys, &auth, &oob, &meeting.first, day(START));
                new.err().map(|refused| refused.error)
            };
            let refused = Some(ReceiveError::Refused(DIVERGED));
            assert_eq!(accept(AUTH, OOB), None);
            assert_eq!(accept([0; 32], OOB), refused);
            assert_eq!(accept(AUTH, [0; 32]), refused);
        }

        /// SW-120: before any message only step 0 is acceptable. SW-116.
        #[test]
        fn only_step_0_opens_a_session() {
            let mut talk = Talk::up_to(2);
            let meeting = Meeting::new();
            let even = talk.bruno.send(9);
            let odd = talk.open();
            for wire in [&even, &odd, &talk.firsts[1]] {
                assert_eq!(derivations(&meeting.refuses(wire)), 0);
            }
            let mut far = meeting.first.clone();
            far[4..8].copy_from_slice(&(u32::MAX - 1).to_be_bytes());
            assert_eq!(derivations(&meeting.refuses(&far)), 0);
        }

        /// SW-125: session, first message and deletions in one transaction.
        #[test]
        fn a_crash_while_accepting_leaves_the_invitation_or_the_session() {
            let meeting = Meeting::new();
            let accept = |store: &mut FakeStore| {
                let (suite, keys) = (&meeting.alice_suite, meeting.keys());
                let (auth, oob) = (auth(), oob());
                let new =
                    Session::accept(suite, keys, &auth, &oob, &meeting.first, day(START)).unwrap();
                new.commit(store)
            };
            let mut store = FakeStore { crash: Some(Crash::Refuses), ..FakeStore::default() };
            assert!(accept(&mut store).is_err());
            assert!(store.commits.is_empty());
            store.crash = Some(Crash::DiesBefore);
            dies(|| accept(&mut store));
            assert!(store.commits.is_empty() && store.state.is_empty());
            store.crash = Some(Crash::DiesAfter);
            dies(|| accept(&mut store));
            assert_eq!(store.commits, [Kind::Accepted]);
            assert!(store.inbox == [text(0)]);
            let mut session = Session::import(&record(&store.state)).unwrap();
            let suite = FakeSuite::default();
            let outcome = session.receive(&suite, &meeting.first).err();
            assert_eq!(outcome, Some(ReceiveError::Refused(DUPLICATE)));
        }

        /// SW-118 for the first envelope. The second attempt, with the keys read
        /// again and even the same randomness, never repeats a key pair.
        #[test]
        fn a_crash_while_replying_leaves_the_keys_or_the_session() {
            let meeting = Meeting::new();
            let suite = FakeSuite::default();
            let keys = ReplierKeys::generate(&suite, &mut FakeRng::new(5)).export();
            let reply = |number: u32, store: &mut FakeStore| {
                let keys = ReplierKeys::import(&record(keys.as_bytes())).unwrap();
                let (block, first) = (verified(meeting.invitation.block()), plaintext(number));
                let mut rng = FakeRng::new(6);
                Session::reply(&suite, keys, &block, oob(), &first, day(START), &mut rng)
                    .unwrap()
                    .commit(store)
            };
            let mut store = FakeStore { crash: Some(Crash::Refuses), ..FakeStore::default() };
            assert!(reply(1, &mut store).is_err());
            store.crash = Some(Crash::DiesBefore);
            dies(|| reply(2, &mut store));
            assert!(store.outbox.is_empty() && store.commits.is_empty());
            store.crash = Some(Crash::DiesAfter);
            dies(|| reply(3, &mut store));
            assert_eq!(store.outbox.len(), 1);
            let session = Session::import(&record(&store.state)).unwrap();
            assert!(session.first_envelope().unwrap().as_bytes()[..] == store.outbox[0]);
            assert!(meeting.accept(&store.outbox[0]).store.inbox == [text(3)]);
            assert_single_use(&[&suite]);
        }

        /// A library that fails is neither a refusal nor an invalid block.
        #[test]
        fn a_failing_library_gives_no_session_on_either_side() {
            let meeting = Meeting::new();
            let block = verified(meeting.invitation.block());
            let mut failures = 0;
            loop {
                let suite = FakeSuite::default();
                let keys = ReplierKeys::generate(&suite, &mut FakeRng::new(2));
                suite.fail_at(failures);
                let (first, mut rng) = (plaintext(0), FakeRng::new(3));
                let reply =
                    Session::reply(&suite, keys, &block, oob(), &first, day(START), &mut rng);
                if suite.stop_failing() {
                    assert!(reply.is_ok());
                    break;
                }
                assert_eq!(reply.err(), Some(ReplyError::Suite(SuiteFailure)));
                failures += 1;
            }
            // Handshake, root, chain, fresh, keys, seal.
            assert_eq!(failures, 6);
            for index in 0..5 {
                // Handshake, root, chain, keys, open.
                meeting.alice_suite.fail_at(index);
                let outcome = meeting.try_accept(&meeting.first).err();
                assert_eq!(outcome, Some(ReceiveError::Suite(SuiteFailure)), "call {index}");
            }
            meeting.accept(&meeting.first);
        }
    }
}

mod ratchet {
    use super::*;

    #[test]
    fn a_conversation_goes_through_many_steps() {
        let mut talk = Talk::up_to(9);
        let counts: Vec<u32> = talk.firsts.iter().map(|wire| pn_of(wire)).collect();
        assert_eq!(counts, [0, 0, 1, 1, 1, 1, 1, 1, 1, 1]);
        let expected: Vec<_> = [1, 3, 5, 7, 9].into_iter().map(text).collect();
        assert!(talk.bruno.store.inbox == expected);
        let late = talk.alice.send(10);
        assert_eq!((step_of(&late), n_of(&late)), (9, 1));
        talk.bruno.receive(&late, 10);
    }

    /// SW-113. Each root step starts from the one before; the even ones from 2 on
    /// take the secret that was encapsulated to the key of the step before.
    #[test]
    fn every_step_descends_from_the_one_before_and_the_even_ones_from_a_kem_secret() {
        let talk = Talk::up_to(6);
        let events = talk.events();
        let Some(Event::Handshake { root: first, .. }) =
            events.iter().find(|event| matches!(event, Event::Handshake { .. }))
        else {
            panic!()
        };
        let mut before = *first;
        // PK_A plays the step before step 0. The invitation drew it second.
        let mut previous = dh_public(&match &talk.alice.suite.events()[..] {
            [_, Event::GenerateDh { secret }, ..] => *secret,
            other => panic!("{other:?}"),
        });
        for step in 0..=6 {
            let wire = &talk.firsts[step as usize];
            let kem = kem_of(wire);
            let ss = (step >= 2 && step % 2 == 0).then(|| {
                let key = kem_of(&talk.firsts[step as usize - 1]);
                kem_shared(key[..1_568].try_into().unwrap(), kem[..1_568].try_into().unwrap())
            });
            let same_step: Vec<&Event> = events
                .iter()
                .filter(|event| matches!(event, Event::Root { step: s, .. } if *s == step))
                .collect();
            assert_eq!(same_step.len(), 2, "one root step on each side");
            assert_eq!(same_step[0], same_step[1]);
            let Event::Root { before: from, dh, ss: mixed, context, root, .. } = same_step[0]
            else {
                panic!()
            };
            assert_eq!((from, mixed), (&before, &ss), "step {step}");
            let expected = RootStep {
                root: before,
                dh: *dh,
                ss,
                th: talk.th(),
                step,
                ratchet: ratchet_of(wire),
                previous,
                kem: &kem,
            };
            assert_eq!(*context, root_context(&expected), "step {step}");
            (before, previous) = (*root, ratchet_of(wire));
        }
    }

    /// SW-114.
    #[test]
    fn a_ratchet_key_is_born_at_the_send_and_lasts_one_step() {
        let mut talk = Talk::up_to(1);
        let born = |events: &[Event]| {
            let birth = |event: &&Event| {
                matches!(
                    event,
                    Event::GenerateDh { .. }
                        | Event::GenerateKem { .. }
                        | Event::Encapsulate { .. }
                )
            };
            events.iter().filter(birth).count()
        };
        for step in 2..8 {
            talk.alice.suite.take_events();
            talk.bruno.suite.take_events();
            let first = talk.open();
            let (sender, receiver) = talk.sides(step);
            assert_eq!(born(&sender.suite.take_events()), 2, "R and the KEM material");
            let more = sender.send_many(3);
            assert_eq!(born(&sender.suite.take_events()), 0);
            for wire in &more {
                assert!(wire[48..1_712] == first[48..1_712], "the same R_s and kem_s");
            }
            let draws = receiver.rng.draws.len();
            receiver.receive(&first, step);
            assert_eq!(born(&receiver.suite.take_events()), 0);
            assert_eq!(receiver.rng.draws.len(), draws);
        }
        let ratchets: HashSet<Key> = talk.firsts.iter().map(|wire| ratchet_of(wire)).collect();
        let kems: HashSet<_> = talk.firsts.iter().map(|wire| kem_of(wire)).collect();
        assert_eq!((ratchets.len(), kems.len()), (8, 8));
    }

    /// SW-122: the transaction that opens a step deletes our half of the one
    /// before. The search is not vain: it finds both before.
    #[test]
    fn accepting_a_step_deletes_the_private_keys_it_answered() {
        for step in [1, 2, 3, 4] {
            let ours = |event| match event {
                Event::GenerateDh { secret } => Some(vec![secret]),
                Event::GenerateKem { seed } => {
                    Some(vec![seed[..32].try_into().unwrap(), seed[32..].try_into().unwrap()])
                }
                _ => None,
            };
            let mut talk = Talk::up_to(step - 1);
            talk.sides(step).0.suite.take_events();
            let first = talk.open();
            let (sender, _) = talk.sides(step);
            let secrets: Vec<Key> =
                sender.suite.events().into_iter().filter_map(ours).flatten().collect();
            assert_eq!(secrets.len(), if step % 2 == 0 { 1 } else { 3 });
            assert!(secrets.iter().all(|secret| contains(&sender.store.state, secret)));
            talk.sides(step).1.receive(&first, step);
            let answer = talk.open();
            let (sender, _) = talk.sides(step);
            let commits = sender.store.commits.len();
            sender.receive(&answer, step + 1);
            assert_eq!(sender.store.commits[commits..], [Kind::Received]);
            for state in [&sender.store.state, &sender.state()] {
                assert!(!secrets.iter().any(|secret| contains(state, secret)), "step {step}");
            }
        }
    }

    /// SW-126, SW-120: out of order inside a step and across steps.
    #[test]
    fn messages_out_of_order_are_all_delivered_once() {
        let mut talk = Talk::up_to(1);
        let early = talk.bruno.send_many(4);
        talk.alice.receive(&early[2], 2);
        talk.pass_from_alice();
        let late = talk.bruno.send_many(3);
        assert_eq!((step_of(&late[0]), pn_of(&late[0])), (4, 4));
        talk.alice.receive(&late[1], 1);
        for (wire, number) in [(&early[3], 3), (&early[0], 0), (&late[2], 2), (&late[0], 0)] {
            talk.alice.receive(wire, number);
        }
        talk.alice.receive(&early[1], 1);
        for wire in early.iter().chain(&late) {
            talk.alice.refuses_for_free(wire, DUPLICATE);
        }
    }

    /// SW-113, SW-120.
    #[test]
    fn any_single_message_of_a_step_opens_it() {
        for step in 0..=4_u32 {
            for survivor in 0..6_u32 {
                if step == 0 {
                    let mut meeting = Meeting::new();
                    let mut wires = vec![meeting.first.clone()];
                    wires.extend((1..6).map(|number| meeting.bruno.send(number)));
                    let mut alice = meeting.accept(&wires[survivor as usize]);
                    let reply = alice.send(9);
                    meeting.bruno.receive(&reply, 9);
                    continue;
                }
                let mut talk = Talk::up_to(step - 1);
                let (sender, receiver) = talk.sides(step);
                let wires = sender.send_many(6);
                receiver.receive(&wires[survivor as usize], survivor);
                let reply = receiver.send(9);
                assert_eq!((step_of(&reply), n_of(&reply)), (step + 1, 0));
                sender.receive(&reply, 9);
            }
        }
    }

    /// SW-120, SW-122 and claims 1, 3 and 5: whatever the network does, every
    /// message is accepted the first time it arrives and never again.
    #[test]
    fn loss_reordering_and_duplication_never_corrupt_the_conversation() {
        for seed in 0..12 {
            random_conversation(seed);
        }
    }

    struct InFlight {
        wire: Wire,
        number: u32,
        to_alice: bool,
    }

    fn random_conversation(seed: u64) {
        let mut dice = Dice(seed);
        let mut talk = Talk::up_to(0);
        let first = InFlight { wire: talk.firsts[0].clone(), number: 0, to_alice: true };
        let mut seen: HashSet<(u32, u32)> = HashSet::from([(0, 0)]);
        // The highest step that each side has received and sent: Alice, Bruno.
        let (mut received, mut sent) = ([0, -1_i64], [-1_i64, 0]);
        let mut in_flight = vec![first];
        let (mut accepted, mut duplicates, mut today) = (0, 0, START);
        for number in 1..500 {
            match dice.roll(20) {
                0..8 => {
                    let to_alice = dice.roll(2) == 0;
                    let sender = if to_alice { &mut talk.bruno } else { &mut talk.alice };
                    let wire = sender.send(number);
                    let side = usize::from(to_alice);
                    let step = i64::from(step_of(&wire));
                    assert_eq!(step, sent[side].max(received[side] + 1));
                    sent[side] = step;
                    in_flight.push(InFlight { wire, number, to_alice });
                }
                8..17 if !in_flight.is_empty() => {
                    let index = dice.roll(in_flight.len());
                    let InFlight { wire, number, to_alice } = &in_flight[index];
                    let client = if *to_alice { &mut talk.alice } else { &mut talk.bruno };
                    let (side, step) = (usize::from(!to_alice), i64::from(step_of(wire)));
                    if seen.insert((step_of(wire), n_of(wire))) {
                        client.receive(wire, *number);
                        received[side] = received[side].max(step);
                        accepted += 1;
                    } else {
                        let deposit_again = step == received[side] && sent[side] > step;
                        client.refuses_for_free(wire, Refusal::Duplicate { deposit_again });
                        duplicates += 1;
                    }
                    if dice.roll(3) > 0 {
                        in_flight.swap_remove(index);
                    }
                }
                17 if !in_flight.is_empty() => {
                    in_flight.swap_remove(dice.roll(in_flight.len()));
                }
                18 => talk.sides(number).0.restart(),
                // Less than the 15 days that a key lives, all together.
                _ if today < START + 14 => {
                    today += 1;
                    talk.alice.new_day(today);
                    talk.bruno.new_day(today);
                }
                _ => {}
            }
        }
        assert!(accepted > 50 && duplicates > 10 && received[0] > 6, "seed {seed}: too quiet");
        assert_single_use(&[&talk.alice.suite, &talk.bruno.suite]);
    }

    /// SplitMix64.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut word = self.0;
            word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            ((word ^ (word >> 31)) % sides as u64) as usize
        }
    }

    #[test]
    fn a_saved_session_goes_on_as_if_never_closed() {
        let mut talk = Talk::up_to(3);
        let wires = talk.bruno.send_many(3);
        talk.alice.receive(&wires[2], 2);
        let mut copy = talk.alice.copy();
        assert!(copy.state() == talk.alice.state(), "the same state gives the same bytes");
        assert_eq!(copy.session.role(), Role::Inviter);
        assert_eq!(copy.session.transcript_hash(), talk.alice.session.transcript_hash());
        assert_eq!(copy.session.recovery_day(), talk.alice.session.recovery_day());
        copy.receive(&wires[0], 0);
        talk.alice.receive(&wires[0], 0);
        assert!(copy.send(8) == talk.alice.send(8));
        assert!(copy.state() == talk.alice.state());
    }

    mod adversary {
        use super::*;

        /// SW-117, SW-121, SW-123 and claim 4, on the message that opens a step.
        fn every_flipped_bit_is_refused(step: u32) {
            let mut talk = Talk::up_to(step - 1);
            let wire = talk.open();
            let (_, receiver) = talk.sides(step);
            for bit in 0..wire.len() * 8 {
                let events = receiver.refuses(&flipped(&wire, bit), DIVERGED);
                assert!(!decrypted(&events), "bit {bit}");
                receiver.suite.take_events();
            }
            receiver.receive(&wire, step);
        }

        #[test]
        fn every_flipped_bit_of_the_first_message_is_refused() {
            let meeting = Meeting::new();
            for bit in 0..meeting.first.len() * 8 {
                let events = meeting.refuses(&flipped(&meeting.first, bit));
                assert!(!decrypted(&events), "bit {bit}");
                meeting.alice_suite.take_events();
            }
            meeting.accept(&meeting.first);
        }

        #[test]
        fn every_flipped_bit_of_an_odd_step_is_refused() {
            every_flipped_bit_is_refused(1);
        }

        #[test]
        fn every_flipped_bit_of_an_even_step_is_refused() {
            every_flipped_bit_is_refused(2);
        }

        /// SW-117, SW-121. An altered counter may look like an old message: then
        /// it is a duplicate, still for free and without effects.
        #[test]
        fn a_flipped_bit_does_not_burn_a_stored_key_nor_a_position() {
            let mut talk = Talk::up_to(1);
            let wires = talk.bruno.send_many(4);
            talk.alice.receive(&wires[2], 2);
            for (wire, number) in [(&wires[0], 0), (&wires[3], 3)] {
                let state = talk.alice.state();
                let header = 0..80 * 8;
                for bit in header.chain((80 * 8..wire.len() * 8).step_by(11)) {
                    talk.alice.suite.take_events();
                    let outcome = talk.alice.try_receive(&flipped(wire, bit)).err();
                    assert!(matches!(outcome, Some(ReceiveError::Refused(_))), "bit {bit}");
                    assert!(!decrypted(&talk.alice.suite.take_events()));
                    assert!(talk.alice.state() == state);
                }
                talk.alice.receive(wire, number);
            }
        }

        /// SW-116, on a session. The rest of the malformed envelopes is judged by
        /// `Envelope::parse`.
        #[test]
        fn malformed_envelopes_are_diverged_before_any_derivation() {
            let mut talk = Talk::up_to(1);
            let wire = talk.open();
            let with = |at: usize, number: u32| {
                let mut wire = wire.clone();
                wire[at..at + 4].copy_from_slice(&number.to_be_bytes());
                wire
            };
            let malformed = [
                wire[..5_839].to_vec(),
                [&wire[..], &[0]].concat(),
                Vec::new(),
                with(0, 0x0201_0000),
                with(0, 0x0102_0000),
                with(0, 0x0101_0001),
                with(12, 2_000),
                with(12, u32::MAX),
                with(8, 2_001),
                flipped(&wire, 1_648 * 8),
                flipped(&wire, 1_711 * 8 + 7),
            ];
            for wire in &malformed {
                talk.alice.refuses_for_free(wire, DIVERGED);
            }
            let mut first = talk.firsts[0].clone();
            first[11] = 1;
            talk.alice.refuses_for_free(&first, DIVERGED);
            talk.alice.receive(&wire, 2);
        }

        /// SW-120: the row "any other", by step number.
        #[test]
        fn a_step_out_of_reach_is_diverged_before_any_derivation() {
            let mut talk = Talk::up_to(3);
            let wire = talk.open();
            let at_step = |step: u32| {
                let mut wire = wire.clone();
                wire[4..8].copy_from_slice(&step.to_be_bytes());
                wire
            };
            // Alice has received step 2 and opened 3. Bruno sends the even steps.
            for step in [1, 3, 5, 6, 8, u32::MAX - 1, u32::MAX] {
                talk.alice.refuses_for_free(&at_step(step), DIVERGED);
            }
            talk.alice.receive(&wire, 4);
        }

        /// SW-120: `r + 2` needs our `r + 1`.
        #[test]
        fn a_step_that_answers_a_step_we_never_opened_is_diverged() {
            let mut talk = Talk::up_to(1);
            // A copy of Bruno talks with a copy of Alice up to step 4.
            let (mut alice, mut bruno) = (talk.alice.copy(), talk.bruno.copy());
            let second = bruno.send(2);
            alice.receive(&second, 2);
            let third = alice.send(3);
            bruno.receive(&third, 3);
            let fourth = bruno.send(4);
            talk.alice.receive(&second, 2);
            talk.alice.refuses_for_free(&fourth, DIVERGED);
        }

        /// SW-120: with `r = -1` only step 1 is acceptable.
        #[test]
        fn before_any_message_the_replier_accepts_only_step_1() {
            let mut talk = Talk::up_to(2);
            let third = talk.open();
            let mut bruno = Meeting::new().bruno;
            bruno.refuses_for_free(&third, DIVERGED);
            bruno.refuses_for_free(&talk.firsts[0].clone(), DIVERGED);
            bruno.refuses_for_free(&talk.firsts[2].clone(), DIVERGED);
            bruno.receive(&talk.firsts[1].clone(), 1);
        }

        /// SW-120, SW-124: a sender that has gone back in time.
        #[test]
        fn a_count_below_our_position_is_diverged_before_any_derivation() {
            let mut talk = Talk::up_to(1);
            let wires = talk.bruno.send_many(3);
            talk.alice.receive(&wires[2], 2);
            talk.pass_from_alice();
            let wire = talk.bruno.send(4);
            assert_eq!(pn_of(&wire), 3);
            for pn in [0, 1, 2] {
                let mut changed = wire.clone();
                changed[8..12].copy_from_slice(&u32::to_be_bytes(pn));
                talk.alice.refuses_for_free(&changed, DIVERGED);
            }
            talk.alice.receive(&wire, 4);
        }

        /// SW-120, SW-124.
        #[test]
        fn a_closed_step_gives_each_stored_key_once_and_only_to_its_own_digest() {
            let mut talk = Talk::up_to(1);
            let wires = talk.bruno.send_many(3);
            talk.alice.receive(&wires[2], 2);
            talk.pass_from_alice();
            let next = talk.bruno.send(4);
            talk.alice.receive(&next, 4);
            // The key of position 0 is there, but this is another step 2.
            for bit in [48 * 8, 80 * 8] {
                talk.alice.refuses_for_free(&flipped(&wires[0], bit), DIVERGED);
            }
            talk.alice.receive(&wires[0], 0);
            talk.alice.refuses_for_free(&wires[0], DUPLICATE);
            talk.alice.receive(&wires[1], 1);
        }

        /// SW-111, SW-121.
        #[test]
        fn a_ratchet_key_that_contributes_nothing_is_diverged() {
            for step in [1, 2, 3] {
                let mut talk = Talk::up_to(step - 1);
                let wire = talk.open();
                let (_, receiver) = talk.sides(step);
                for low in LOW_ORDER {
                    let mut changed = wire.clone();
                    changed[48..80].copy_from_slice(&low);
                    let events = receiver.refuses(&changed, DIVERGED);
                    assert_eq!(roots(&events), 0, "a root key from no secret");
                }
                receiver.receive(&wire, step);
            }
        }

        /// SW-113: whoever knows root key and ratchet key but forgets `SS_2`.
        #[test]
        fn an_even_step_without_its_kem_secret_is_refused() {
            let mut talk = Talk::up_to(1);
            let ratchet = [0x77; 32];
            let mut kem = [0; 1_632];
            kem[..1_568].fill(0xc7);
            let key = kem_of(&talk.firsts[1]);
            let ss = kem_shared(key[..1_568].try_into().unwrap(), kem[..1_568].try_into().unwrap());
            let without = talk.forge(&ratchet, &kem, None, 1);
            let with = talk.forge(&ratchet, &kem, Some(ss), 1);
            talk.alice.refuses(&without, DIVERGED);
            talk.alice.receive(&with, 7);
        }

        /// SW-123, trap D10.
        #[test]
        fn a_non_canonical_kem_key_under_a_valid_tag_is_diverged() {
            for step in [1, 3] {
                let mut talk = Talk::up_to(step - 1);
                let ratchet = [0x78; 32];
                let mut kem = [0; 1_632];
                kem[..1_568].fill(0x11);
                let mut bad = kem;
                bad[..1_568].copy_from_slice(&not_canonical(kem[..1_568].try_into().unwrap()));
                let pn = u32::from(step > 1);
                let (bad, good) =
                    (talk.forge(&ratchet, &bad, None, pn), talk.forge(&ratchet, &kem, None, pn));
                talk.bruno.refuses(&bad, DIVERGED);
                // The forgery is good in everything else.
                talk.bruno.receive(&good, 7);
            }
        }

        /// SW-121, trap A05: the most expensive refusal.
        #[test]
        fn a_refusal_costs_at_most_one_root_step_and_3999_chain_steps() {
            let mut talk = Talk::up_to(1);
            let wires = talk.bruno.send_many(2_000);
            talk.alice.receive(&wires[0], 0);
            talk.pass_from_alice();
            let last = talk.bruno.send_many(2_000).pop().unwrap();
            assert_eq!((pn_of(&last), n_of(&last)), (2_000, 1_999));
            let events = talk.alice.refuses(&flipped(&last, 5_808 * 8), DIVERGED);
            assert_eq!((roots(&events), chains(&events)), (1, 3_999));
            talk.alice.receive(&last, 1_999);
        }

        /// SW-121: the same bound for the first message, plus the handshake.
        #[test]
        fn a_refused_first_message_costs_at_most_the_handshake_and_2000_chain_steps() {
            let mut meeting = Meeting::new();
            let last = meeting.bruno.send_many(1_999).pop().unwrap();
            assert_eq!(n_of(&last), 1_999);
            let events = meeting.refuses(&flipped(&last, 5_808 * 8));
            let handshakes = events.iter().filter(|e| matches!(e, Event::Handshake { .. }));
            assert_eq!((handshakes.count(), roots(&events), chains(&events)), (1, 1, 2_000));
        }

        /// SW-122, trap D06 on the side of the receiver.
        #[test]
        fn a_crash_while_receiving_saves_everything_or_nothing() {
            for step in [1, 2] {
                let mut talk = Talk::up_to(step - 1);
                let wire = talk.open();
                let (_, receiver) = talk.sides(step);
                let (state, disk) = (receiver.state(), receiver.store.clone());

                drop(receiver.session.receive(&receiver.suite, &wire).unwrap());
                assert!(receiver.state() == state, "dropped without commit");

                receiver.store.crash = Some(Crash::Refuses);
                let incoming = receiver.session.receive(&receiver.suite, &wire).unwrap();
                assert!(incoming.commit(&mut receiver.store).is_err());
                assert!(receiver.state() == state, "failed commit");

                receiver.store.crash = Some(Crash::DiesBefore);
                dies(|| receiver.try_receive(&wire));
                assert!(receiver.store.state == disk.state);
                assert_eq!(receiver.store.acks, disk.acks);
                assert!(receiver.store.inbox == disk.inbox);
                receiver.restart();

                receiver.store.crash = Some(Crash::DiesAfter);
                dies(|| receiver.try_receive(&wire));
                receiver.restart();
                assert_eq!(receiver.store.acks, disk.acks + 1);
                assert_eq!(receiver.store.inbox.len(), disk.inbox.len() + 1);
                assert!(receiver.store.inbox.last().unwrap()[..] == text(step));
                receiver.refuses_for_free(&wire, DUPLICATE);
            }
        }

        /// SW-124: a failing library is not the fault of the envelope.
        #[test]
        fn a_failing_library_is_no_refusal_and_changes_nothing() {
            let mut talk = Talk::up_to(1);
            let wires = talk.bruno.send_many(3);
            let state = talk.alice.state();
            let mut failures = 0;
            loop {
                talk.alice.suite.fail_at(failures);
                let outcome = talk.alice.session.receive(&talk.alice.suite, &wires[2]).map(drop);
                if talk.alice.suite.stop_failing() {
                    assert_eq!(outcome, Ok(()));
                    break;
                }
                assert_eq!(outcome, Err(ReceiveError::Suite(SuiteFailure)));
                assert!(talk.alice.state() == state);
                failures += 1;
            }
            // Root, three chain steps, keys, open.
            assert_eq!(failures, 6);
            talk.alice.receive(&wires[2], 2);
        }

        /// SW-120 to SW-124: a rolled back sender opens the same step again. The
        /// notice comes at the first message, and the genuine step goes on.
        #[test]
        fn a_fork_shows_as_diverged_at_the_peer_and_the_good_messages_go_on() {
            let mut talk = Talk::up_to(1);
            let mut old = talk.bruno.copy();
            old.rng = FakeRng::new(77);
            let genuine = talk.bruno.send_many(2);
            talk.alice.receive(&genuine[0], 0);
            let forked = old.send(5);
            assert_eq!(step_of(&forked), 2);
            talk.alice.refuses_for_free(&forked, DIVERGED);
            talk.alice.receive(&genuine[1], 1);
        }

        /// The same fork seen by the side that went back.
        #[test]
        fn a_fork_shows_as_diverged_at_the_side_that_went_back() {
            let mut talk = Talk::up_to(1);
            let mut old = talk.bruno.copy();
            old.rng = FakeRng::new(77);
            talk.pass();
            let third = talk.open();
            // It has not opened step 2 again yet: impossible step.
            old.refuses_for_free(&third, DIVERGED);
            // It has, with another key: wrong tag.
            old.send(5);
            old.refuses(&third, DIVERGED);
            talk.bruno.receive(&third, 3);
        }

        /// RFC 0003, §10: a rollback in the middle of a chain loses messages, but
        /// repeats no key.
        #[test]
        fn a_rollback_in_the_middle_of_a_chain_shows_as_duplicates() {
            let mut talk = Talk::up_to(2);
            let mut old = talk.bruno.copy();
            let genuine = talk.bruno.send(20);
            talk.alice.receive(&genuine, 20);
            let repeated = old.send(21);
            assert_eq!(n_of(&repeated), n_of(&genuine));
            talk.alice.refuses_for_free(&repeated, DUPLICATE);
            let further = old.send(22);
            talk.alice.receive(&further, 22);
            assert_single_use(&[&talk.bruno.suite, &old.suite]);
        }

        #[test]
        fn a_truncated_or_extended_record_is_corrupt() {
            let talk = Talk::up_to(3);
            let suite = FakeSuite::default();
            let bytes = |record: Record| record.as_bytes().to_vec();
            let invitation = InvitationKeys::generate(&suite, day(1), &mut FakeRng::new(1));
            let replier = ReplierKeys::generate(&suite, &mut FakeRng::new(1));
            fn check(whole: &[u8], import: impl Fn(&Record) -> Option<CorruptRecord>) {
                assert_eq!(import(&record(whole)), None);
                for len in 0..whole.len() {
                    assert_eq!(import(&record(&whole[..len])), Some(CorruptRecord), "{len}");
                }
                assert_eq!(import(&record(&[whole, &[0]].concat())), Some(CorruptRecord));
            }
            for state in [talk.alice.state(), talk.bruno.state()] {
                check(&state, |record| Session::import(record).err());
            }
            check(&bytes(invitation.export()), |record| InvitationKeys::import(record).err());
            check(&bytes(replier.export()), |record| ReplierKeys::import(record).err());
        }
    }
}

mod sending {
    use super::*;

    /// SW-116, SW-118: the envelope is what was saved, always of one size.
    #[test]
    fn what_a_send_releases_is_what_it_saved() {
        let mut talk = Talk::up_to(2);
        for number in 0..3 {
            let wire = talk.alice.send(number);
            assert_eq!(wire.len(), 5_840);
            assert!(talk.alice.store.outbox.last() == Some(&wire));
            assert!(talk.alice.store.state == talk.alice.state());
            assert_eq!(talk.alice.store.commits.last(), Some(&Kind::Sent));
        }
    }

    /// SW-119: content without confirmation travels as a new message. The
    /// `msg_id` is inside the plaintext, which is the same.
    #[test]
    fn content_sent_again_is_a_new_envelope_at_a_new_position() {
        let mut talk = Talk::up_to(0);
        let (first, second) = (talk.alice.send(5), talk.alice.send(5));
        assert_eq!((n_of(&first), n_of(&second)), (0, 1));
        assert_ne!(first[16..48], second[16..48]);
        assert_ne!(first[1_712..5_808], second[1_712..5_808]);
        talk.bruno.receive(&second, 5);
        talk.bruno.receive(&first, 5);
    }

    /// SW-119, exception 3.
    #[test]
    fn the_reply_stays_available_until_step_1_is_accepted() {
        let mut meeting = Meeting::new();
        let first = |client: &Client| {
            client.session.first_envelope().map(|envelope| envelope.as_bytes().to_vec())
        };
        meeting.bruno.send_many(3);
        assert!(first(&meeting.bruno).as_ref() == Some(&meeting.first));
        meeting.bruno.new_day(START + 5);
        meeting.bruno.restart();
        assert!(first(&meeting.bruno).as_ref() == Some(&meeting.first));
        let mut alice = meeting.accept(&meeting.first);
        assert!(first(&alice).is_none());
        let reply = alice.send(1);
        meeting.bruno.receive(&reply, 1);
        assert!(first(&meeting.bruno).is_none());
        meeting.bruno.restart();
        assert!(first(&meeting.bruno).is_none());
        assert!(!contains(&meeting.bruno.store.state, &meeting.first[1_712..1_776]));
    }

    /// SW-119. The search is not vain: it finds the envelope before.
    #[test]
    fn the_last_envelope_goes_when_the_next_step_is_accepted() {
        let mut talk = Talk::up_to(2);
        let last = talk.alice.send_many(2).pop().unwrap();
        assert!(contains(&talk.alice.store.state, &last[1_712..1_776]));
        talk.bruno.receive(&last, 1);
        let answer = talk.bruno.send(4);
        talk.alice.receive(&answer, 4);
        assert!(!contains(&talk.alice.store.state, &last[1_712..1_776]));
        assert!(talk.alice.deposit_again().is_none());
    }

    /// SW-119, SW-124 and claim 5, trap A08. Nothing of Bruno's step 2 arrives,
    /// until both have used all their positions.
    #[test]
    fn two_sides_at_the_cap_start_again_when_the_link_heals() {
        let mut talk = Talk::up_to(1);
        let lost = talk.bruno.send_many(2_000);
        let alone = talk.alice.send_many(1_999);
        assert_eq!((n_of(&lost[1_999]), n_of(&alone[1_998])), (1_999, 1_999));
        for client in [&mut talk.alice, &mut talk.bruno] {
            at_the_cap_only_the_last_envelope_goes_out(client);
        }

        // Alice's last envelope reaches Bruno, whose next step is already open: there
        // is no new message to ask for.
        talk.bruno.receive(&alone[1_998], 1_998);
        assert!(!talk.bruno.session.reply_due());
        assert_eq!(talk.bruno.try_send(1), Err(SendError::AwaitingReply));
        // The second time it says that Alice may have missed his step.
        talk.bruno.refuses_for_free(&alone[1_998], DEPOSIT_AGAIN);
        // Both reasons on a day that already had its deposit, after a restart too.
        assert!(talk.bruno.session.awaiting_reply());
        assert!(talk.bruno.deposit_again().is_none());
        talk.bruno.restart();
        talk.bruno.refuses_for_free(&alone[1_998], DEPOSIT_AGAIN);
        assert!(talk.bruno.deposit_again().is_none());
        talk.bruno.new_day(START + 9);
        let again = talk.bruno.deposit_again().unwrap();
        assert!(again == lost[1_999]);
        talk.alice.receive(&again, 1_999);
        assert!(talk.alice.session.reply_due());
        assert!(!talk.alice.session.awaiting_reply());
        talk.alice.refuses_for_free(&again, DUPLICATE);

        let answer = talk.alice.send(3);
        assert_eq!((step_of(&answer), pn_of(&answer), n_of(&answer)), (3, 2_000, 0));
        assert!(!talk.alice.session.reply_due());
        talk.bruno.receive(&answer, 3);
        assert!(!talk.bruno.session.awaiting_reply());
        let answer = talk.bruno.send(4);
        talk.alice.receive(&answer, 4);
    }

    /// Two days at the cap, with a restart in each.
    fn at_the_cap_only_the_last_envelope_goes_out(client: &mut Client) {
        let last = client.store.outbox.last().unwrap().clone();
        assert!(client.session.awaiting_reply());
        for today in [START + 1, START + 2] {
            client.new_day(today);
            let (state, draws) = (client.state(), client.rng.draws.len());
            client.suite.take_events();
            assert_eq!(client.try_send(1), Err(SendError::AwaitingReply));
            assert!(client.state() == state);
            assert_eq!(client.rng.draws.len(), draws);
            assert_eq!(client.suite.take_events(), []);

            assert!(client.deposit_again().as_ref() == Some(&last));
            assert_eq!(client.store.commits.last(), Some(&Kind::DepositedAgain));
            assert!(client.store.outbox.last() == Some(&last));
            assert!(client.deposit_again().is_none(), "twice in a day");
            client.restart();
            assert!(client.deposit_again().is_none(), "twice in a day, after a restart");
            assert!(client.session.awaiting_reply());
            assert_eq!(derivations(&client.suite.take_events()), 0);
        }
    }

    #[test]
    fn the_cap_is_at_the_message_after_the_2000th() {
        let mut talk = Talk::up_to(1);
        talk.bruno.send_many(1_999);
        assert!(!talk.bruno.session.awaiting_reply());
        assert_eq!(n_of(&talk.bruno.send(1)), 1_999);
        assert!(talk.bruno.session.awaiting_reply());
        assert_eq!(talk.bruno.try_send(1), Err(SendError::AwaitingReply));
    }

    /// SW-119: one deposit a day, and none is used up without a commit.
    #[test]
    fn a_deposit_that_was_not_saved_is_still_due() {
        let mut talk = Talk::up_to(1);
        let last = talk.bruno.send(2);
        talk.bruno.new_day(START + 1);
        drop(talk.bruno.session.deposit_again().unwrap());
        talk.bruno.store.crash = Some(Crash::Refuses);
        let again = talk.bruno.session.deposit_again().unwrap();
        assert!(again.commit(&mut talk.bruno.store).is_err());
        talk.bruno.store.crash = Some(Crash::DiesBefore);
        dies(|| talk.bruno.deposit_again());
        talk.bruno.restart();
        assert!(talk.bruno.deposit_again() == Some(last));
        talk.bruno.new_day(START + 2);
        talk.bruno.store.crash = Some(Crash::DiesAfter);
        dies(|| talk.bruno.deposit_again());
        talk.bruno.restart();
        assert!(talk.bruno.deposit_again().is_none());
    }

    /// SW-119: one limit for both reasons, and it concerns repetitions only. A new
    /// envelope never counts and never resets it, not even in a new step.
    #[test]
    fn a_new_envelope_neither_counts_as_a_repeated_deposit_nor_allows_another() {
        let mut talk = Talk::up_to(2);
        talk.open();
        let last = talk.alice.send(1);
        assert!(talk.alice.deposit_again() == Some(last));
        let newer = talk.alice.send(2);
        assert!(talk.alice.deposit_again().is_none(), "a new envelope reset the limit");
        let answer = talk.bruno.send(3);
        talk.bruno.receive(&newer, 2);
        talk.alice.refuses_for_free(&talk.firsts[2].clone(), DEPOSIT_AGAIN);
        talk.alice.receive(&answer, 3);
        let answer = talk.bruno.send(4);
        assert_eq!(step_of(&answer), 4);
        talk.alice.receive(&answer, 4);
        let opened = talk.alice.send(5);
        assert_eq!(step_of(&opened), 5);
        assert!(talk.alice.deposit_again().is_none(), "a new step reset the limit");
        talk.alice.restart();
        assert!(talk.alice.deposit_again().is_none());
        talk.alice.new_day(START + 1);
        assert!(talk.alice.deposit_again() == Some(opened));
    }

    /// SW-124: only `n = 1999` of the current step says that the peer is at the
    /// cap. The request lives in the state until our next step is open.
    #[test]
    fn a_reply_is_due_from_the_last_position_until_our_next_step() {
        let mut talk = Talk::up_to(1);
        let wires = talk.bruno.send_many(2_000);
        talk.alice.receive(&wires[1_998], 1_998);
        assert!(!talk.alice.session.reply_due());

        talk.alice.store.crash = Some(Crash::DiesBefore);
        dies(|| talk.alice.try_receive(&wires[1_999]));
        talk.alice.restart();
        assert!(!talk.alice.session.reply_due(), "due for a message that was not saved");
        talk.alice.store.crash = Some(Crash::DiesAfter);
        dies(|| talk.alice.try_receive(&wires[1_999]));
        talk.alice.restart();
        assert!(talk.alice.session.reply_due(), "lost with the process");

        // Neither another message, nor a refusal, nor the days cancel it.
        talk.alice.receive(&wires[1_990], 1_990);
        talk.alice.refuses_for_free(&wires[1_999], DUPLICATE);
        talk.alice.new_day(START + 20);
        assert!(talk.alice.session.reply_due());
        // Nor a send that was not saved.
        talk.alice.store.crash = Some(Crash::DiesBefore);
        dies(|| talk.alice.try_send(1));
        talk.alice.restart();
        assert!(talk.alice.session.reply_due());
        talk.alice.send(1);
        assert!(!talk.alice.session.reply_due());
        talk.alice.restart();
        assert!(!talk.alice.session.reply_due());
    }

    /// SW-124: the peer has already gone on.
    #[test]
    fn the_last_position_of_a_closed_step_makes_no_reply_due() {
        let mut talk = Talk::up_to(1);
        let wires = talk.bruno.send_many(2_000);
        talk.alice.receive(&wires[0], 0);
        talk.pass_from_alice();
        let next = talk.bruno.send(4);
        talk.alice.receive(&next, 4);
        talk.alice.receive(&wires[1_999], 1_999);
        assert!(!talk.alice.session.reply_due());
    }

    /// SW-124, SW-125: the session is born with the request in it.
    #[test]
    fn a_first_message_at_the_last_position_makes_a_reply_due_after_a_crash_too() {
        let mut meeting = Meeting::new();
        let wires = meeting.bruno.send_many(1_999);
        assert!(!meeting.accept(&wires[1_997]).session.reply_due());
        assert!(meeting.accept(&wires[1_998]).session.reply_due());

        let (suite, keys) = (&meeting.alice_suite, meeting.keys());
        let new = Session::accept(suite, keys, &auth(), &oob(), &wires[1_998], day(START));
        let mut store = FakeStore { crash: Some(Crash::DiesAfter), ..FakeStore::default() };
        dies(|| new.unwrap().commit(&mut store));
        assert_eq!(store.commits, [Kind::Accepted]);
        assert!(Session::import(&record(&store.state)).unwrap().reply_due());
    }

    /// SW-124.
    #[test]
    fn a_duplicate_asks_for_a_deposit_only_if_our_next_step_is_open() {
        let mut talk = Talk::up_to(2);
        let current = talk.firsts[2].clone();
        talk.alice.refuses_for_free(&current, DUPLICATE);
        let last = talk.open();
        talk.alice.refuses_for_free(&current, DEPOSIT_AGAIN);
        // A closed step says nothing about what the peer misses.
        let closed = talk.firsts[0].clone();
        talk.alice.refuses_for_free(&closed, DUPLICATE);
        // The day of the first deposit does not count: only that of a repetition.
        assert!(talk.alice.deposit_again() == Some(last.clone()));
        talk.alice.refuses_for_free(&current, DEPOSIT_AGAIN);
        assert!(talk.alice.deposit_again().is_none(), "twice in a day");
        talk.alice.new_day(START + 1);
        assert!(talk.alice.deposit_again() == Some(last));
    }

    mod adversary {
        use super::*;

        /// SW-118, trap D06. The generator repeats itself after every crash, as
        /// on a machine restored from an image.
        #[test]
        fn a_crash_while_sending_releases_nothing_unsaved_and_repeats_no_key() {
            for step in [1, 2] {
                let mut talk = Talk::up_to(step - 1);
                let (sender, receiver) = talk.sides(step);
                let (state, disk, rng) = (sender.state(), sender.store.clone(), sender.rng.clone());

                drop(sender.session.send(&sender.suite, &plaintext(1), &mut sender.rng).unwrap());
                assert!(sender.state() == state, "dropped without commit");

                sender.rng = rng.clone();
                sender.store.crash = Some(Crash::Refuses);
                let outgoing =
                    sender.session.send(&sender.suite, &plaintext(2), &mut sender.rng).unwrap();
                assert!(outgoing.commit(&mut sender.store).is_err());
                assert!(sender.state() == state, "failed commit");

                sender.rng = rng.clone();
                sender.store.crash = Some(Crash::DiesBefore);
                dies(|| sender.try_send(3));
                assert!(sender.store.state == disk.state);
                assert!(sender.store.outbox == disk.outbox);
                sender.restart();

                sender.rng = rng.clone();
                sender.store.crash = Some(Crash::DiesAfter);
                dies(|| sender.try_send(4));
                sender.restart();
                assert_eq!(sender.store.outbox.len(), disk.outbox.len() + 1);

                sender.rng = rng;
                let next = sender.send(5);
                assert_eq!((step_of(&next), n_of(&next)), (step, 1));
                let saved = sender.store.outbox[disk.outbox.len()].clone();
                receiver.receive(&next, 5);
                receiver.receive(&saved, 4);
                assert_single_use(&[&sender.suite]);
            }
        }

        /// SW-115, trap D11.
        #[test]
        fn two_copies_of_a_state_never_share_a_key_for_two_plaintexts() {
            let talk = Talk::up_to(2);
            let copy_with = |seed: Option<u64>| {
                let mut copy = talk.bruno.copy();
                if let Some(seed) = seed {
                    copy.rng = FakeRng::new(seed);
                }
                copy
            };
            let keys = |client: &Client| {
                let seal = |event| match event {
                    Event::Seal { keys, .. } => Some(keys),
                    _ => None,
                };
                client.suite.events().into_iter().find_map(seal).unwrap()
            };
            let (mut one, mut same, mut other_text, mut other_rnd) =
                (copy_with(None), copy_with(None), copy_with(None), copy_with(Some(50)));
            let genuine = one.send(1);
            assert!(same.send(1) == genuine, "only identical messages give identical bytes");
            other_text.send(2);
            other_rnd.send(1);
            assert_ne!(keys(&one), keys(&other_text));
            assert_ne!(keys(&one), keys(&other_rnd));
            // Neither half alone.
            assert_ne!(keys(&one)[..32], keys(&other_text)[..32]);
            assert_ne!(keys(&one)[32..], keys(&other_text)[32..]);
            assert_single_use(&[&one.suite, &same.suite, &other_text.suite, &other_rnd.suite]);
        }

        /// SW-115.
        #[test]
        fn the_randomness_behind_fresh_is_new_and_never_sent() {
            let mut talk = Talk::up_to(1);
            talk.bruno.suite.take_events();
            let wires = talk.bruno.send_many(3);
            let rnd = |event| match event {
                Event::Fresh { rnd } => Some(rnd),
                _ => None,
            };
            let drawn: Vec<Key> = talk.bruno.suite.events().into_iter().filter_map(rnd).collect();
            assert_eq!(drawn.iter().collect::<HashSet<_>>().len(), 3);
            for (rnd, wire) in drawn.iter().zip(&wires) {
                assert!(talk.bruno.rng.draws.iter().any(|draw| draw == rnd), "not from the rng");
                assert!(!contains(wire, rnd));
                assert!(!contains(&talk.bruno.store.state, rnd));
            }
        }

        #[test]
        fn a_failing_library_encrypts_nothing_and_changes_nothing() {
            let mut talk = Talk::up_to(1);
            let (state, rng) = (talk.bruno.state(), talk.bruno.rng.clone());
            let mut failures = 0;
            loop {
                talk.bruno.suite.fail_at(failures);
                talk.bruno.rng = rng.clone();
                let Client { suite, rng, session, .. } = &mut talk.bruno;
                let outcome = session.send(suite, &plaintext(2), rng).map(drop);
                if suite.stop_failing() {
                    assert_eq!(outcome, Ok(()));
                    break;
                }
                assert_eq!(outcome, Err(SendError::Suite(SuiteFailure)));
                assert!(talk.bruno.state() == state);
                failures += 1;
            }
            // Root, chain, fresh, keys, seal.
            assert_eq!(failures, 5);
        }
    }
}

mod time {
    use super::*;

    /// SW-126: the window of one skip, below `pn` and below `n`.
    #[test]
    fn a_jump_stores_the_last_512_keys_of_each_chain() {
        let mut talk = Talk::up_to(1);
        let before = talk.bruno.send_many(2_000);
        talk.alice.receive(&before[0], 0);
        talk.pass_from_alice();
        let after = talk.bruno.send_many(2_000);
        talk.alice.receive(&after[1_999], 1_999);
        // Below pn = 2000: 1488 to 1999. Below n = 1999: 1487 to 1998.
        talk.alice.refuses_for_free(&before[1_487], DUPLICATE);
        talk.alice.receive(&before[1_488], 1_488);
        talk.alice.receive(&before[1_999], 1_999);
        talk.alice.refuses_for_free(&after[1_486], DUPLICATE);
        talk.alice.receive(&after[1_487], 1_487);
        talk.alice.receive(&after[1_998], 1_998);
        // Used once.
        talk.alice.refuses_for_free(&before[1_488], DUPLICATE);
        talk.alice.refuses_for_free(&after[1_487], DUPLICATE);
    }

    /// SW-126: a used key is no longer in the state.
    #[test]
    fn a_stored_key_is_deleted_when_it_is_used() {
        let mut talk = Talk::up_to(1);
        let wires = talk.bruno.send_many(2);
        talk.alice.receive(&wires[1], 1);
        let key = message_key(&talk.bruno, &wires[0]);
        assert!(contains(&talk.alice.store.state, &key));
        talk.alice.receive(&wires[0], 0);
        assert!(!contains(&talk.alice.store.state, &key));
    }

    /// SW-126: 2048 keys in all, and the lowest `(step, n)` goes first.
    #[test]
    fn beyond_2048_keys_the_lowest_position_is_forgotten() {
        let mut talk = Talk::up_to(1);
        let mut steps = Vec::new();
        for _ in 0..4 {
            let wires = talk.bruno.send_many(2_000);
            talk.alice.receive(&wires[1_999], 1_999);
            steps.push(wires);
            talk.pass_from_alice();
        }
        let full = talk.alice.copy();
        // 4 * 512 keys: the lowest one is still there.
        let mut whole = full.copy();
        whole.receive(&steps[0][1_487], 1_487);
        // One more, position 0 of a new step.
        let wires = talk.bruno.send_many(2);
        let mut alice = full.copy();
        alice.receive(&wires[1], 1);
        alice.refuses_for_free(&steps[0][1_487], DUPLICATE);
        alice.receive(&steps[0][1_488], 1_488);
        alice.receive(&steps[1][1_487], 1_487);
        alice.receive(&wires[0], 0);
    }

    /// SW-126: with 32 messages a day at most 512 steps close in 16 days.
    #[test]
    fn the_steps_closed_in_16_days_are_all_listed() {
        let mut talk = Talk::up_to(0);
        for today in START..START + 16 {
            talk.alice.new_day(today);
            talk.bruno.new_day(today);
            for _ in 0..32 {
                talk.pass();
                talk.pass();
            }
        }
        // 512 steps of Bruno closed: 0 to 1022.
        assert_eq!(talk.step(), 1_024);
        for step in [0, 2, 510, 1_022] {
            let wire = talk.firsts[step].clone();
            talk.alice.refuses_for_free(&wire, DUPLICATE);
        }
    }

    /// SW-126.
    #[test]
    fn a_session_remembers_at_most_1024_closed_steps() {
        let mut talk = Talk::up_to(2_048);
        // Closed at Alice: the 1024 even steps from 0 to 2046.
        let [first, second] = [0, 2].map(|step: usize| talk.firsts[step].clone());
        talk.alice.refuses_for_free(&first, DUPLICATE);
        talk.pass();
        talk.pass();
        talk.alice.refuses_for_free(&first, DIVERGED);
        talk.alice.refuses_for_free(&second, DUPLICATE);
    }

    /// SW-127, without messages and after a restart too.
    #[test]
    fn a_stored_key_lives_15_days_and_not_16() {
        let mut talk = Talk::up_to(1);
        let wires = talk.bruno.send_many(2);
        talk.alice.new_day(START + 3);
        talk.alice.receive(&wires[1], 1);
        let key = message_key(&talk.bruno, &wires[0]);
        for restarted in [false, true] {
            let mut alice = talk.alice.copy();
            alice.new_day(START + 3 + 15);
            assert!(contains(&alice.store.state, &key));
            let mut in_time = alice.copy();
            in_time.receive(&wires[0], 0);
            alice.new_day(START + 3 + 16);
            assert_eq!(alice.store.commits.last(), Some(&Kind::NewDay));
            assert!(!contains(&alice.store.state, &key));
            if restarted {
                alice.restart();
            }
            assert!(!contains(&alice.state(), &key));
            alice.refuses_for_free(&wires[0], DUPLICATE);
        }
    }

    /// SW-127: a client switched off for a month deletes before anything else.
    #[test]
    fn days_missed_while_off_count_as_well() {
        let mut talk = Talk::up_to(1);
        let wires = talk.bruno.send_many(2);
        talk.alice.receive(&wires[1], 1);
        talk.alice.restart();
        talk.alice.new_day(START + 30);
        assert_eq!(talk.alice.session.today(), day(START + 30));
        talk.alice.refuses_for_free(&wires[0], DUPLICATE);
        let next = talk.alice.send(3);
        talk.bruno.receive(&next, 3);
    }

    /// SW-127, SW-120.
    #[test]
    fn a_closed_step_is_listed_for_15_days_and_not_16() {
        let mut talk = Talk::up_to(1);
        let first = talk.firsts[0].clone();
        talk.alice.new_day(START + 4);
        // Step 2 closes step 0.
        talk.pass();
        talk.alice.new_day(START + 4 + 15);
        talk.alice.refuses_for_free(&first, DUPLICATE);
        talk.alice.new_day(START + 4 + 16);
        talk.alice.refuses_for_free(&first, DIVERGED);
        talk.alice.restart();
        talk.alice.refuses_for_free(&first, DIVERGED);
        // The current step does not expire.
        let current = talk.firsts[2].clone();
        talk.alice.refuses_for_free(&current, DUPLICATE);
    }

    /// SW-127, and `today` never goes back (§1).
    #[test]
    fn a_day_that_is_not_later_changes_nothing() {
        let mut talk = Talk::up_to(1);
        let wires = talk.bruno.send_many(2);
        talk.alice.receive(&wires[1], 1);
        talk.alice.new_day(START + 8);
        let state = talk.alice.state();
        for today in [START + 8, START + 7, 0] {
            talk.alice.new_day(today);
            assert!(talk.alice.state() == state);
            assert_eq!(talk.alice.session.today(), day(START + 8));
        }
    }

    /// SW-127: the expiry is saved. A failed save is tried again.
    #[test]
    fn an_expiry_that_was_not_saved_is_done_again() {
        let mut talk = Talk::up_to(1);
        let wires = talk.bruno.send_many(2);
        talk.alice.receive(&wires[1], 1);
        let key = message_key(&talk.bruno, &wires[0]);
        let state = talk.alice.state();
        talk.alice.store.crash = Some(Crash::Refuses);
        assert!(talk.alice.session.new_day(day(START + 16), &mut talk.alice.store).is_err());
        assert!(talk.alice.state() == state, "a day that is not saved has not come");
        talk.alice.store.crash = Some(Crash::DiesBefore);
        dies(|| talk.alice.new_day(START + 16));
        talk.alice.restart();
        assert!(contains(&talk.alice.state(), &key));
        talk.alice.store.crash = Some(Crash::DiesAfter);
        dies(|| talk.alice.new_day(START + 16));
        talk.alice.restart();
        assert!(!contains(&talk.alice.state(), &key));
        assert_eq!(talk.alice.session.today(), day(START + 16));
    }

    /// SW-129, trap D19: the day on which the material was made, for both roles.
    #[test]
    fn the_recovery_day_is_that_of_the_kem_material_and_not_of_the_step() {
        let mut talk = Talk::up_to(0);
        let days =
            |talk: &Talk| (talk.alice.session.recovery_day(), talk.bruno.session.recovery_day());
        // Alice counts from the invitation, Bruno from his encapsulation to it.
        assert_eq!(days(&talk), (day(MADE), day(START)));
        let mut today = START;
        let mut expected = (MADE, START);
        for _ in 0..5 {
            // Alice makes a key: it has entered nobody's root yet.
            today += 1;
            talk.alice.new_day(today);
            let made = today;
            let odd = talk.open();
            talk.alice.send(1);
            assert_eq!(days(&talk), (day(expected.0), day(expected.1)));
            // Bruno receives it a day later, and opens his step a day after that.
            today += 1;
            talk.bruno.new_day(today);
            talk.bruno.receive(&odd, talk.firsts.len() as u32 - 1);
            assert_eq!(days(&talk).1, day(expected.1));
            today += 1;
            talk.bruno.new_day(today);
            let even = talk.open();
            expected.1 = today;
            assert_eq!(days(&talk), (day(expected.0), day(expected.1)));
            // More messages of the same step count for nothing.
            today += 1;
            talk.bruno.new_day(today);
            talk.bruno.send(2);
            assert_eq!(days(&talk).1, day(expected.1));
            // Alice receives it: only now her key counts, from the day it was made.
            talk.alice.new_day(today);
            talk.alice.receive(&even, talk.firsts.len() as u32 - 1);
            expected.0 = made;
            assert_eq!(days(&talk), (day(expected.0), day(expected.1)));
            talk.alice.restart();
            talk.bruno.restart();
            assert_eq!(days(&talk), (day(expected.0), day(expected.1)));
        }
    }

    /// SW-129. The notice belongs to the client: here only what it is counted from.
    #[test]
    fn without_answers_the_recovery_day_stands_still() {
        let mut talk = Talk::up_to(2);
        let stalled = [talk.alice.session.recovery_day(), talk.bruno.session.recovery_day()];
        assert_eq!(stalled, [day(START), day(START)]);
        for today in START + 1..=START + 8 {
            talk.bruno.new_day(today);
            let wire = talk.bruno.send(today);
            talk.alice.new_day(today);
            talk.alice.receive(&wire, today);
        }
        for session in [&talk.alice.session, &talk.bruno.session] {
            assert_eq!(session.recovery_day(), day(START));
            // "More than 7 days old" begins today.
            assert_eq!(session.today().get() - session.recovery_day().get(), 8);
        }
    }
}

mod theft {
    use super::*;

    /// The first step whose keys the thief does not have. It must not have those
    /// of any later one.
    fn first_secret_step(talk: &Talk, thief: &Thief, from: u32) -> u32 {
        let knows = |step: &u32| thief.knows(&talk.root_of(*step).1);
        let first = (from..=talk.step()).find(|step| !knows(step)).unwrap();
        assert!(!(first..=talk.step()).any(|step| knows(&step)));
        first
    }

    /// The four rows of the recovery table (§11), SW-113 and SW-114. `ours` says
    /// whether the sending chain of the victim is open at the moment of the copy.
    fn recovers(victim: Role, ours: bool, expected: [u32; 3]) {
        for turn in [2, 4] {
            // `L` is even if it belongs to Bruno.
            let latest = turn + u32::from((victim == Role::Inviter) == ours);
            let mut talk = Talk::up_to(latest - 1);
            let wire = talk.open();
            if !ours {
                talk.sides(latest).1.receive(&wire, latest);
            }
            let client = if victim == Role::Inviter { &talk.alice } else { &talk.bruno };
            let stolen = client.store.state.clone();
            if ours {
                talk.sides(latest).1.receive(&wire, latest);
            }
            (0..6).for_each(|_| talk.pass());
            for (broken, distance) in
                [Broken::Nothing, Broken::X25519, Broken::MlKem].into_iter().zip(expected)
            {
                let thief = Thief::new(&stolen, &talk.events(), broken);
                assert!(thief.knows(&talk.root_of(latest).0), "the copy holds no root key");
                let first = first_secret_step(&talk, &thief, latest + 1);
                assert_eq!(first, latest + distance, "L = {latest}, broken: {broken:?}");
            }
        }
    }

    #[test]
    fn an_inviter_with_an_open_chain_recovers_as_in_the_table() {
        recovers(Role::Inviter, true, [2, 3, 2]);
    }

    #[test]
    fn an_inviter_about_to_open_recovers_as_in_the_table() {
        recovers(Role::Inviter, false, [1, 2, 1]);
    }

    #[test]
    fn a_replier_with_an_open_chain_recovers_as_in_the_table() {
        recovers(Role::Replier, true, [2, 2, 2]);
    }

    #[test]
    fn a_replier_about_to_open_recovers_as_in_the_table() {
        recovers(Role::Replier, false, [1, 1, 1]);
    }

    /// Claim 6, and the limit of §12: only the keys of messages not yet arrived.
    #[test]
    fn a_stolen_state_does_not_open_messages_already_read() {
        let mut talk = Talk::up_to(3);
        let wires = talk.bruno.send_many(3);
        talk.alice.receive(&wires[0], 0);
        talk.alice.receive(&wires[2], 2);
        let thief = Thief::new(&talk.alice.store.state, &talk.events(), Broken::Nothing);
        let key = |wire: &Wire| message_key(&talk.bruno, wire);
        assert!(thief.knows(&key(&wires[1])), "the copy holds no skipped key");
        for wire in [&talk.firsts[0], &talk.firsts[2], &wires[0], &wires[2]] {
            assert!(!thief.knows(&key(wire)));
        }
        for sent in [&talk.firsts[1], &talk.firsts[3]] {
            assert!(!thief.knows(&message_key(&talk.alice, sent)));
        }
    }
}

/// The doubles themselves: if this fails, the other failures mean nothing.
#[test]
fn the_toy_exchange_commutes_and_knows_its_low_order_points() {
    for seed in 0..50 {
        let (a, b) = ([seed; 32], [seed ^ 0x80; 32]);
        let shared = dh_shared(&a, &dh_public(&b));
        assert!(shared.is_some());
        assert_eq!(shared, dh_shared(&b, &dh_public(&a)));
        assert_eq!(LOW_ORDER.map(|low| dh_shared(&a, &low)), [None, None]);
    }
}

/// Adversarial review.
mod attack {
    use super::*;

    /// RFC 0003, §1 ("an invitation serves for a single session") and SW-125: once
    /// the first acceptance is committed, the same keys must not open another. Using
    /// them again does not compile (see the examples of the module): here, they come
    /// back whenever there is no session, and only then.
    #[test]
    fn an_invitation_consumed_by_a_commit_opens_no_second_session() {
        let Meeting { invitation, alice_suite: suite, first, .. } = Meeting::new();
        let saved = invitation.export().as_bytes().to_vec();
        let accept = |keys: InvitationKeys, wire: &[u8]| {
            Session::accept(&suite, keys, &auth(), &oob(), wire, day(START))
        };
        let refused = accept(invitation, &flipped(&first, 5_808 * 8)).err().unwrap();
        assert_eq!(refused.error, ReceiveError::Refused(DIVERGED));
        assert!(refused.keys.export().as_bytes() == saved);

        let mut store = FakeStore { crash: Some(Crash::Refuses), ..FakeStore::default() };
        let failed = accept(refused.keys, &first).unwrap().commit(&mut store).err().unwrap();
        assert_eq!(format!("{failed:?}"), "NotAccepted { error: DiskFull, .. }");
        assert!(failed.keys.export().as_bytes() == saved);
        assert!(store.commits.is_empty());

        let committed: (Session, Plaintext) =
            accept(failed.keys, &first).unwrap().commit(&mut store).unwrap();
        assert!(*committed.1.as_bytes() == text(0));
        assert_eq!(store.commits, [Kind::Accepted]);
    }

    #[test]
    fn the_cap_of_step_0_is_awaiting_a_reply_too() {
        let mut bruno = Meeting::new().bruno;
        bruno.send_many(1_998);
        assert!(!bruno.session.awaiting_reply());
        bruno.send(1);
        assert!(bruno.session.awaiting_reply());
        assert_eq!(bruno.try_send(1), Err(SendError::AwaitingReply));
    }

    /// The last field of a saved state is the day of the last closed step, and
    /// before the count of the closed steps comes the day of the last key.
    #[test]
    fn a_saved_key_or_closed_step_from_a_day_to_come_is_corrupt() {
        let mut talk = Talk::up_to(1);
        let closed = Talk::up_to(2).alice.state();
        let wires = talk.bruno.send_many(2);
        talk.alice.receive(&wires[1], 1);
        let whole = talk.alice.state();
        // This one also has step 0 closed: 4 + 40 bytes after the last key.
        for (state, from_end) in [(closed, 4), (whole, 4 + 40 + 4)] {
            let at = state.len() - from_end;
            assert_eq!(number_at(&state, at), START);
            let mut later = state.clone();
            later[at..at + 4].copy_from_slice(&(START + 1).to_be_bytes());
            assert!(Session::import(&record(&state)).is_ok());
            assert!(Session::import(&record(&later)).is_err(), "it would outlive SW-127");
        }
    }

    /// No altered state panics, neither when read nor when used.
    #[test]
    fn hostile_states_never_panic() {
        let mut talk = Talk::up_to(3);
        let wires = talk.alice.send_many(3);
        talk.bruno.receive(&wires[2], 2);
        let mut sources =
            vec![talk.alice.state(), talk.bruno.state(), Meeting::new().bruno.state()];
        talk.pass();
        sources.extend([talk.alice.state(), talk.bruno.state()]);
        let (suite, mut seed, mut read) = (FakeSuite::default(), 1_u64, 0);
        let mut next = |limit: usize| {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            (seed >> 33) as usize % limit
        };
        for round in 0..40_000 {
            let mut state = sources[round % sources.len()].clone();
            // Near both ends, where the numbers are, or anywhere.
            let at = match next(3) {
                0 => next(160),
                1 => state.len() - 4 - next(200),
                _ => next(state.len() - 4),
            };
            let value = [0, 1, 2, 1_999, 2_000, u32::MAX, u32::MAX - 1, START][next(8)];
            state[at..at + 4].copy_from_slice(&value.to_be_bytes());
            let Ok(mut session) = Session::import(&record(&state)) else { continue };
            read += 1;
            assert!(session.export().as_bytes() == state, "two forms of one state");
            let store = &mut FakeStore::default();
            for wire in wires.iter().chain(&talk.firsts) {
                drop(session.receive(&suite, wire).map(|new| new.commit(store)));
            }
            drop(
                session
                    .send(&suite, &plaintext(1), &mut FakeRng::new(9))
                    .map(|new| new.commit(store)),
            );
            drop(session.deposit_again().map(|new| new.commit(store)));
            session.new_day(day(u32::MAX), store).unwrap();
        }
        assert!(read > 1_000, "{read}");
    }
}
