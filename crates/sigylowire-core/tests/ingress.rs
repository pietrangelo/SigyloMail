//! The node's admission pipeline end to end, with a real AEAD behind the port.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod support;

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, HashSet, btree_map::Entry},
    rc::Rc,
    sync::Mutex,
    thread,
};

use sigylowire_core::{
    Action, Admitted, AuthenticationFailed, Command, Delivery, DiscardReason, Discarded, Epoch,
    EpochKeys, EpochLog, EpochLogUnavailable, EpochWindow, FRAME_LEN, Frame, FrameError,
    FrameOpener, HEADER_LAYER_LEN, HEADER_LEN, HopDelay, InMemoryReplayGuard, KeyRefused,
    MalformedRequest, NODE_ID_LEN, NodeIngress, Opened, PREFIX_LEN, REQUEST_LEN, ReplayError,
    ReplayGuard, ReplayTag, Request, RequestParts, SurbOfAnotherEpoch, UnixTime,
};
use support::{
    HOP_DELAY_MS, Log, NEXT_HOP, NODE, NOW, SESSION, SURB_ID, TestHop, Wire, guard, middle_of,
    node, node_logging_to, node_with, request, rng, surb_bytes,
};

const HEADER_AT: usize = PREFIX_LEN + NODE_ID_LEN;
const FILLER_AT: usize = HEADER_AT + HEADER_LAYER_LEN;
const PAYLOAD_AT: usize = HEADER_AT + HEADER_LEN;

const FORGED: DiscardReason = DiscardReason::Authentication(AuthenticationFailed);
const REPLAYED: DiscardReason = DiscardReason::Replay(ReplayError::Replayed);

fn at(offset: i32) -> Epoch {
    Epoch::new(NOW.get().checked_add_signed(offset).unwrap())
}

fn now() -> UnixTime {
    middle_of(NOW)
}

/// Seconds after the end of `NOW`.
fn after_now(seconds: u64) -> UnixTime {
    UnixTime::from_seconds(3_600 * 1_001 + seconds)
}

/// An instant at which both `NOW` and the epoch before it are accepted.
fn start_of_now() -> UnixTime {
    UnixTime::from_seconds(3_600 * 1_000)
}

fn delivered(outcome: Result<Admitted, Discarded>) -> Delivery {
    match outcome.unwrap() {
        Admitted::Deliver(delivery) => delivery,
        other => panic!("expected a delivery: {other:?}"),
    }
}

/// The frame for the client, with the checks that every reply must pass.
fn to_client(outcome: Result<Admitted, Discarded>) -> Wire {
    match outcome.unwrap() {
        Admitted::DeliverToClient { session, wire } => {
            assert!(session == SESSION);
            wire
        }
        other => panic!("expected a reply: {other:?}"),
    }
}

fn reason(outcome: Result<Admitted, Discarded>) -> DiscardReason {
    outcome.unwrap_err().reason()
}

#[test]
fn every_command_round_trips_from_client_to_node() {
    let hop = TestHop::new(7);
    let mut node = node();
    let commands = [
        (Command::Deposit, 1),
        (Command::Fetch, 2),
        (Command::AckDelete, 3),
        (Command::EpochSync, 4),
    ];
    for (command, code) in commands {
        let sent = request(NOW, command, b"hey!");
        assert_eq!(sent.as_bytes()[..4], [code, 0, 0, 0]);
        let wire = hop.seal(NOW, u32::from(code), sent.as_bytes());
        let delivery = delivered(node.accept(now(), &wire[..], &mut rng()));
        assert_eq!(delivery.epoch(), NOW);
        let RequestParts { command: received, surb, body } = delivery.into_parts().unwrap();
        assert_eq!(received, Ok(command));
        assert_eq!(surb.epoch, NOW);
        assert!(*surb.to_bytes().as_bytes() == surb_bytes(NOW));
        assert_eq!(body.as_bytes()[..5], *b"hey!\0");
        assert!(Request::new(command, surb, body.as_bytes()).as_bytes() == sent.as_bytes());
    }
}

#[test]
fn a_transit_frame_is_forwarded_once() {
    let wire = TestHop::new(7).seal_transit(NOW, 1, 1);
    let mut node = node();
    match node.accept(now(), &wire[..], &mut rng()).unwrap() {
        Admitted::Forward(forward) => {
            assert_eq!(forward.next, NEXT_HOP);
            assert_eq!(Some(forward.delay), HopDelay::from_millis(HOP_DELAY_MS));
            assert_eq!(Frame::parse(&forward.wire[..]).unwrap().dest, NEXT_HOP.as_bytes());
        }
        other => panic!("expected a forward: {other:?}"),
    }
    assert_eq!(reason(node.accept(now(), &wire[..], &mut rng())), REPLAYED);
}

/// The table of section 6.5, byte by byte.
#[test]
fn a_reply_leaves_as_a_deliver_frame_for_its_session() {
    let wire = TestHop::new(7).seal_reply(NOW, 1);
    let reply = to_client(node().accept(now(), &wire[..], &mut rng()));
    assert_eq!(reply[..4], [0x01, 0x04, 0x01, 0x00]);
    assert_eq!(reply[4..8], [0, 0, 0x03, 0xe8]);
    assert_eq!(reply[8..24], *SURB_ID.as_bytes());
    assert_eq!(reply[24..40], [0; 16]);
    assert!(reply[4_808..] == wire[4_808..]);
}

/// Section 6.5. A reply that arrives late still says the epoch it was built for,
/// not the one of the gateway's clock.
#[test]
fn a_reply_keeps_the_epoch_of_its_frame() {
    for epoch in [at(-1), NOW] {
        let wire = TestHop::new(7).seal_reply(epoch, 1);
        let mut node = node_with(guard(8), start_of_now());
        let reply = to_client(node.accept(start_of_now(), &wire[..], &mut rng()));
        assert_eq!(reply[4..8], epoch.get().to_be_bytes());
    }
}

#[test]
fn frames_are_accepted_in_any_order_within_the_window() {
    let hop = TestHop::new(7);
    let mut node = node_with(guard(8), start_of_now());
    let frames = [(0, 5), (-1, 0), (0, 3), (-1, 1), (0, 4), (0, 2)]
        .map(|(epoch, unique)| (unique, hop.deposit(at(epoch), unique, &unique.to_be_bytes())));
    for (unique, wire) in &frames {
        let delivery = delivered(node.accept(start_of_now(), &wire[..], &mut rng()));
        let parts = delivery.into_parts().unwrap();
        assert_eq!(parts.body.as_bytes()[..4], unique.to_be_bytes());
    }
    for (_, wire) in &frames {
        assert_eq!(reason(node.accept(start_of_now(), &wire[..], &mut rng())), REPLAYED);
    }
}

/// Memory stays bounded because advancing the clock forgets closed epochs.
#[test]
fn advancing_the_clock_frees_capacity() {
    let hop = TestHop::new(7);
    let mut node = node_with(guard(1), now());
    for offset in 0..10 {
        let [first, second] = [1, 2].map(|unique| hop.deposit(at(offset), unique, b""));
        let time = middle_of(at(offset));
        assert!(node.accept(time, &first[..], &mut rng()).is_ok());
        assert_eq!(
            reason(node.accept(time, &second[..], &mut rng())),
            DiscardReason::Replay(ReplayError::Full)
        );
        assert_eq!(node.replay_guard().remembered(), 1);
    }
}

/// An opener that opens nothing and records how it was used.
#[derive(Clone, Default)]
struct Spy {
    headers_opened: Rc<Cell<u32>>,
    oldest_key: Rc<Cell<Option<Epoch>>>,
}

impl FrameOpener for Spy {
    type Instructions = ();

    fn open_header(&self, _: &Frame<'_>) -> Result<Opened<()>, AuthenticationFailed> {
        self.headers_opened.set(self.headers_opened.get() + 1);
        Err(AuthenticationFailed)
    }
    fn open_payload(&self, (): (), _: &Frame<'_>) -> Result<Action, AuthenticationFailed> {
        Err(AuthenticationFailed)
    }
    fn forget_before(&mut self, oldest: Epoch) {
        self.oldest_key.set(Some(oldest));
    }
}

/// SW-022.
#[test]
fn closing_an_epoch_destroys_its_keys_together_with_its_tags() {
    let spy = Spy::default();
    let window = EpochWindow::starting_at(now());
    let mut node = NodeIngress::new(NODE, spy.clone(), guard(1), Log::default(), window);
    assert!(node.accept(middle_of(at(3)), &[], &mut rng()).is_err());
    assert_eq!(spy.oldest_key.get(), Some(at(3)));
}

/// SW-022. Expired keys must not wait for the next frame to disappear.
#[test]
fn keys_are_destroyed_at_start_and_without_traffic() {
    let spy = Spy::default();
    let window = EpochWindow::resuming_after(NOW, now());
    let mut node = NodeIngress::new(NODE, spy.clone(), guard(1), Log::default(), window);
    assert_eq!(spy.oldest_key.get(), Some(at(1)));
    node.advance_to(middle_of(at(5)));
    assert_eq!(spy.oldest_key.get(), Some(at(5)));
}

/// An opener with a key per epoch. It is careless: it takes the key of any epoch
/// and drops none, so only the node keeps closed epochs closed. It does write
/// down which keys it was told to destroy.
#[derive(Clone, Default)]
struct KeyRing {
    keys: Rc<RefCell<BTreeMap<Epoch, TestHop>>>,
    oldest: Rc<Cell<Option<Epoch>>>,
}

impl KeyRing {
    fn epochs(&self) -> Vec<Epoch> {
        self.keys.borrow().keys().copied().collect()
    }
}

impl FrameOpener for KeyRing {
    type Instructions = u8;

    fn open_header(&self, frame: &Frame<'_>) -> Result<Opened<u8>, AuthenticationFailed> {
        self.keys.borrow().get(&frame.epoch).ok_or(AuthenticationFailed)?.open_header(frame)
    }
    fn open_payload(&self, left: u8, frame: &Frame<'_>) -> Result<Action, AuthenticationFailed> {
        self.keys.borrow().get(&frame.epoch).ok_or(AuthenticationFailed)?.open_payload(left, frame)
    }
    fn forget_before(&mut self, oldest: Epoch) {
        self.oldest.set(Some(oldest));
    }
}

impl EpochKeys for KeyRing {
    type PrivateKey = TestHop;

    fn install_key(&mut self, epoch: Epoch, key: TestHop) -> Result<(), KeyRefused> {
        let mut keys = self.keys.borrow_mut();
        let Entry::Vacant(vacant) = keys.entry(epoch) else {
            return Err(KeyRefused::AlreadyInstalled);
        };
        vacant.insert(key);
        Ok(())
    }
}

/// A node whose opener has the key 7 for `NOW` and nothing else.
fn node_with_keys(
    log: Log,
    window: EpochWindow,
) -> (KeyRing, NodeIngress<KeyRing, InMemoryReplayGuard, Log>) {
    let mut ring = KeyRing::default();
    ring.install_key(NOW, TestHop::new(7)).unwrap();
    (ring.clone(), NodeIngress::new(NODE, ring, guard(8), log, window))
}

/// SW-022. Rebuilding the node to give it a key would lose tags, log and window.
#[test]
fn a_key_installed_while_running_opens_its_epoch_and_keeps_the_rest() {
    let log = Log::default();
    let (_, mut node) = node_with_keys(log.clone(), EpochWindow::starting_at(now()));
    let old = TestHop::new(7).deposit(NOW, 1, b"x");
    let new = TestHop::new(8).deposit(at(1), 1, b"y");
    assert!(node.accept(now(), &old[..], &mut rng()).is_ok());
    assert_eq!(reason(node.accept(after_now(0), &new[..], &mut rng())), FORGED);

    assert_eq!(node.install_key(after_now(0), at(1), TestHop::new(8)), Ok(()));
    assert_eq!(node.replay_guard().remembered(), 1);
    assert_eq!(log.entries(), [NOW]);

    let delivery = delivered(node.accept(after_now(0), &new[..], &mut rng()));
    assert_eq!(delivery.epoch(), at(1));
    for wire in [&old, &new] {
        assert_eq!(reason(node.accept(after_now(0), &wire[..], &mut rng())), REPLAYED);
    }
    assert_eq!(log.entries(), [NOW, at(1)]);
}

/// The refusal of the opener reaches the caller.
#[test]
fn a_second_key_for_an_epoch_is_refused_and_the_first_stays() {
    let (_, mut node) = node_with_keys(Log::default(), EpochWindow::starting_at(now()));
    assert_eq!(node.install_key(now(), NOW, TestHop::new(8)), Err(KeyRefused::AlreadyInstalled));
    let wire = TestHop::new(7).deposit(NOW, 1, b"x");
    assert!(node.accept(now(), &wire[..], &mut rng()).is_ok());
}

mod adversary {
    use super::*;

    /// SW-022. The opener would take the key: the node must not even offer it.
    #[test]
    fn a_key_for_a_closed_epoch_never_reaches_the_opener() {
        let (ring, mut node) =
            node_with_keys(Log::default(), EpochWindow::starting_at(start_of_now()));
        assert_eq!(
            node.install_key(start_of_now(), at(-2), TestHop::new(9)),
            Err(KeyRefused::EpochForgotten)
        );
        // Still open for the tolerance.
        assert_eq!(node.install_key(start_of_now(), at(-1), TestHop::new(9)), Ok(()));

        node.advance_to(after_now(900));
        node.advance_to(now());
        for closed in [Epoch::new(0), at(-2), NOW] {
            let refused = node.install_key(now(), closed, TestHop::new(9));
            assert_eq!(refused, Err(KeyRefused::EpochForgotten));
        }
        assert_eq!(node.install_key(now(), at(1), TestHop::new(9)), Ok(()));
        assert_eq!(ring.epochs(), [at(-1), NOW, at(1)]);
    }

    /// SW-022. No frame and no tick since `NOW`, then a key three epochs later:
    /// what counts is the time of the call, not the last time the node looked.
    #[test]
    fn a_late_key_is_judged_by_the_clock_of_its_arrival() {
        let (ring, mut node) = node_with_keys(Log::default(), EpochWindow::starting_at(now()));
        let wire = TestHop::new(7).deposit(NOW, 1, b"x");
        assert!(node.accept(now(), &wire[..], &mut rng()).is_ok());

        let late = node.install_key(middle_of(at(3)), at(1), TestHop::new(9));
        assert_eq!(late, Err(KeyRefused::EpochForgotten));
        assert_eq!(ring.epochs(), [NOW]);
        // Refused or not, keys and tags of the closed epochs are gone.
        assert_eq!(ring.oldest.get(), Some(at(3)));
        assert_eq!(node.replay_guard().remembered(), 0);
        assert_eq!(node.install_key(middle_of(at(3)), at(3), TestHop::new(9)), Ok(()));
    }

    /// SW-020. The same instant that closes an epoch to frames closes it to keys.
    #[test]
    fn a_key_is_refused_from_the_second_its_epoch_closes() {
        for (seconds, expected) in
            [(3_600 + 899, Ok(())), (3_600 + 900, Err(KeyRefused::EpochForgotten))]
        {
            let (_, mut node) = node_with_keys(Log::default(), EpochWindow::starting_at(now()));
            let outcome = node.install_key(after_now(seconds), at(1), TestHop::new(9));
            assert_eq!(outcome, expected);
        }
    }

    /// SW-022. The time of an installation is remembered like that of a frame.
    #[test]
    fn a_clock_set_back_after_an_installation_reopens_nothing() {
        let (ring, mut node) = node_with_keys(Log::default(), EpochWindow::starting_at(now()));
        assert_eq!(node.install_key(middle_of(at(3)), at(3), TestHop::new(9)), Ok(()));
        for closed in [NOW, at(1), at(2)] {
            let refused = node.install_key(now(), closed, TestHop::new(9));
            assert_eq!(refused, Err(KeyRefused::EpochForgotten));
        }
        assert_eq!(ring.epochs(), [NOW, at(3)]);
        assert_eq!(ring.oldest.get(), Some(at(3)));
        // The careless opener still has this key.
        let wire = TestHop::new(7).deposit(NOW, 1, b"x");
        assert_eq!(reason(node.accept(now(), &wire[..], &mut rng())), DiscardReason::OutsideWindow);
    }

    /// SW-042. By the clock `NOW` is open, but its tags are lost.
    #[test]
    fn a_restarted_node_takes_keys_only_for_epochs_never_opened() {
        let window = EpochWindow::resuming_after(NOW, now());
        let mut node = NodeIngress::new(NODE, KeyRing::default(), guard(8), Log::default(), window);
        for closed in [at(-1), NOW] {
            let refused = node.install_key(now(), closed, TestHop::new(7));
            assert_eq!(refused, Err(KeyRefused::EpochForgotten));
        }
        assert_eq!(node.install_key(now(), at(1), TestHop::new(7)), Ok(()));
        for (epoch, accepted) in [(NOW, false), (at(1), true)] {
            let wire = TestHop::new(7).deposit(epoch, 1, b"x");
            assert_eq!(node.accept(after_now(0), &wire[..], &mut rng()).is_ok(), accepted);
        }
    }

    /// SW-020. Keys arrive early. Having one opens nothing before its time.
    #[test]
    fn a_key_that_arrives_early_does_not_move_the_window() {
        let (_, mut node) = node_with_keys(Log::default(), EpochWindow::starting_at(now()));
        assert_eq!(node.install_key(now(), at(1), TestHop::new(7)), Ok(()));
        let [current, early] = [NOW, at(1)].map(|epoch| TestHop::new(7).deposit(epoch, 1, b"x"));
        assert_eq!(
            reason(node.accept(now(), &early[..], &mut rng())),
            DiscardReason::OutsideWindow
        );
        assert!(node.accept(now(), &current[..], &mut rng()).is_ok());
        assert!(node.accept(after_now(0), &early[..], &mut rng()).is_ok());
    }

    fn flipped(wire: &Wire, bit: usize) -> Wire {
        let mut wire = wire.clone();
        wire[bit / 8] ^= 1 << (bit % 8);
        wire
    }

    /// SW-037. The mailbox must answer these with a refusal, so the reply block
    /// survives. Every code but the four of the specification, zero included, and
    /// every bit of the reserved bytes.
    #[test]
    fn a_malformed_request_is_delivered_with_its_reply_block() {
        let hop = TestHop::new(7);
        let mut node = node();
        let unknown = (0..=u8::MAX).filter(|code| !(1..=4).contains(code)).map(|code| (0, code));
        let reserved = (1..4).flat_map(|at| (0..8).map(move |bit| (at, 1 << bit)));
        for (unique, (offset, value)) in (0..).zip(unknown.chain(reserved)) {
            let mut plaintext = *request(NOW, Command::Fetch, b"").as_bytes();
            plaintext[offset] = value;
            let wire = hop.seal(NOW, unique, &plaintext);
            let delivery = delivered(node.accept(now(), &wire[..], &mut rng()));
            let parts = delivery.into_parts().unwrap();
            assert_eq!(parts.command, Err(MalformedRequest), "byte {offset}: {value}");
            assert!(*parts.surb.to_bytes().as_bytes() == surb_bytes(NOW));
        }
    }

    #[test]
    fn a_truncated_frame_is_discarded() {
        let wire = TestHop::new(7).deposit(NOW, 1, b"x");
        let actual = FRAME_LEN - 1;
        assert_eq!(
            reason(node().accept(now(), &wire[..actual], &mut rng())),
            DiscardReason::Frame(FrameError::WrongLength { actual })
        );
    }

    /// SW-030, SW-031, SW-034, SW-040 (trap D01). Exhaustive over every bit of
    /// prefix, destination and own header layer: a flip is discarded and leaves no
    /// trace, so the genuine frame is still accepted afterwards.
    #[test]
    fn a_flip_in_any_authenticated_bit_is_discarded_and_burns_nothing() {
        let genuine = TestHop::new(7).deposit(NOW, 1, b"x");
        let mut node = node();
        for bit in 0..FILLER_AT * 8 {
            let reason = reason(node.accept(now(), &flipped(&genuine, bit)[..], &mut rng()));
            match bit / 8 {
                1 => assert!(matches!(
                    reason,
                    DiscardReason::Frame(FrameError::UnknownKind(_)) | DiscardReason::WrongKind
                )),
                0 | 2 | 3 => assert!(matches!(reason, DiscardReason::Frame(_))),
                4..PREFIX_LEN => assert_eq!(reason, DiscardReason::OutsideWindow),
                PREFIX_LEN..HEADER_AT => assert_eq!(reason, DiscardReason::NotForThisNode),
                _ => assert_eq!(reason, FORGED),
            }
        }
        assert!(node.accept(now(), &genuine[..], &mut rng()).is_ok());
    }

    /// SW-035. The filler is authenticated by nobody, so changing it is not detected.
    /// It must not make a second copy look new either. Exhaustive over its bits.
    #[test]
    fn a_flip_in_the_filler_does_not_make_a_copy_look_new() {
        let genuine = TestHop::new(7).deposit(NOW, 1, b"x");
        let mut node = node();
        assert!(node.accept(now(), &flipped(&genuine, FILLER_AT * 8)[..], &mut rng()).is_ok());
        for bit in FILLER_AT * 8..PAYLOAD_AT * 8 {
            assert_eq!(
                reason(node.accept(now(), &flipped(&genuine, bit)[..], &mut rng())),
                REPLAYED
            );
        }
    }

    /// SW-036. Exhaustive over the payload, at the last hop. Each copy is authentic
    /// up to its header, so each needs a node that has not seen the frame.
    #[test]
    fn a_flip_in_any_payload_bit_is_discarded_on_delivery() {
        let genuine = TestHop::new(7).deposit(NOW, 1, b"x");
        for bit in PAYLOAD_AT * 8..FRAME_LEN * 8 {
            assert_eq!(
                reason(node().accept(now(), &flipped(&genuine, bit)[..], &mut rng())),
                FORGED
            );
        }
    }

    /// The order of section 6.7: the tag is registered before the payload is opened.
    #[test]
    fn a_copy_with_a_changed_payload_burns_the_tag() {
        let genuine = TestHop::new(7).deposit(NOW, 1, b"x");
        let mut node = node();
        assert_eq!(
            reason(node.accept(now(), &flipped(&genuine, PAYLOAD_AT * 8)[..], &mut rng())),
            FORGED
        );
        assert_eq!(reason(node.accept(now(), &genuine[..], &mut rng())), REPLAYED);
    }

    /// SW-035. The test adapter hands back the old filler untouched, as a careless
    /// one would. None of it may leave the node, whoever wrote it.
    #[test]
    fn a_forwarded_frame_carries_the_next_layers_and_only_new_filler() {
        for hops_left in 1..=3 {
            let wire = TestHop::new(7).seal_transit(NOW, 1, hops_left);
            let mut rng = rng();
            let [first, second] =
                [(); 2].map(|()| match node().accept(now(), &wire[..], &mut rng).unwrap() {
                    Admitted::Forward(forward) => forward.wire,
                    other => panic!("expected a forward: {other:?}"),
                });
            let filler_at = HEADER_AT + usize::from(hops_left) * HEADER_LAYER_LEN;
            assert!(first[..PREFIX_LEN] == wire[..PREFIX_LEN]);
            assert!(first[HEADER_AT..filler_at] == wire[HEADER_AT..filler_at]);
            assert!(first[PAYLOAD_AT..] == wire[PAYLOAD_AT..]);
            for block in (filler_at..PAYLOAD_AT).step_by(16) {
                let block = block..(block + 16).min(PAYLOAD_AT);
                assert!(first[block.clone()] != wire[block.clone()]);
                assert!(first[block.clone()] != second[block]);
            }
        }
    }

    /// SW-036 (trap D07). The known limit of layered routing: a hop that only forwards
    /// vouches for its header. A changed payload travels on until the last hop.
    #[test]
    fn a_transit_hop_detects_a_flip_in_the_header_but_not_in_the_payload() {
        let hop = TestHop::new(7);
        let mut header = hop.seal_transit(NOW, 1, 1);
        header[FILLER_AT - 1] ^= 1;
        let mut payload = hop.seal_transit(NOW, 1, 1);
        payload[PAYLOAD_AT] ^= 1;
        let mut node = node();
        assert_eq!(reason(node.accept(now(), &header[..], &mut rng())), FORGED);
        assert!(matches!(node.accept(now(), &payload[..], &mut rng()), Ok(Admitted::Forward(_))));
    }

    #[test]
    fn a_replay_is_discarded_until_its_epoch_closes_and_after() {
        let wire = TestHop::new(7).deposit(NOW, 1, b"x");
        let mut node = node();
        assert!(node.accept(now(), &wire[..], &mut rng()).is_ok());
        for time in [now(), after_now(0), after_now(899)] {
            assert_eq!(reason(node.accept(time, &wire[..], &mut rng())), REPLAYED);
        }
        // The last instant is in the past: a clock set back reopens nothing.
        for time in [after_now(900), now()] {
            assert_eq!(
                reason(node.accept(time, &wire[..], &mut rng())),
                DiscardReason::OutsideWindow
            );
        }
    }

    #[test]
    fn a_frame_moved_to_another_open_epoch_or_key_is_a_forgery_not_a_replay() {
        let mut moved = TestHop::new(7).deposit(at(-1), 1, b"x");
        let mut node = node_with(guard(8), start_of_now());
        assert!(node.accept(start_of_now(), &moved[..], &mut rng()).is_ok());
        moved[4..8].copy_from_slice(&NOW.get().to_be_bytes());
        let foreign = TestHop::new(8).deposit(NOW, 1, b"x");
        for wire in [moved, foreign] {
            assert_eq!(reason(node.accept(start_of_now(), &wire[..], &mut rng())), FORGED);
        }
    }

    /// SW-032. Frames that public fields already rule out cost no private-key work.
    #[test]
    fn no_key_is_used_for_another_node_another_link_or_a_closed_epoch() {
        let spy = Spy::default();
        let window = EpochWindow::starting_at(now());
        let mut node = NodeIngress::new(NODE, spy.clone(), guard(1), Log::default(), window);
        let genuine = TestHop::new(7).deposit(NOW, 1, b"x");
        for bit in (0..HEADER_AT).map(|byte| byte * 8) {
            assert!(node.accept(now(), &flipped(&genuine, bit)[..], &mut rng()).is_err());
        }
        assert_eq!(spy.headers_opened.get(), 0);
        assert!(node.accept(now(), &genuine[..], &mut rng()).is_err());
        assert_eq!(spy.headers_opened.get(), 1);
    }

    /// SW-041. Trap D02.
    #[test]
    fn concurrent_copies_of_one_frame_are_accepted_once() {
        let wire = TestHop::new(7).deposit(NOW, 1, b"x");
        let node = Mutex::new(node());
        let accepted = thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope
                        .spawn(|| node.lock().unwrap().accept(now(), &wire[..], &mut rng()).is_ok())
                })
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).filter(|ok| *ok).count()
        });
        assert_eq!(accepted, 1);
    }

    /// SW-042. The clock reads 5 s after an epoch opens, then, after the restart,
    /// 5 s before it. The stored epoch keeps the frame out, then and later.
    #[test]
    fn a_restart_with_a_slow_clock_does_not_reopen_a_replay() {
        let opens = |offset: u64| UnixTime::from_seconds(3_600 * 1_001 - 900 + offset);
        let wire = TestHop::new(7).deposit(at(1), 1, b"x");
        let log = Log::default();
        let mut before = node_logging_to(log.clone(), EpochWindow::starting_at(opens(5)));
        assert!(before.accept(opens(5), &wire[..], &mut rng()).is_ok());
        drop(before);

        let restarted = UnixTime::from_seconds(3_600 * 1_001 - 905);
        let window = EpochWindow::resuming_after(log.last().unwrap(), restarted);
        let mut after = node_logging_to(log, window);
        for time in [restarted, opens(5), after_now(0), after_now(1_800)] {
            assert_eq!(
                reason(after.accept(time, &wire[..], &mut rng())),
                DiscardReason::OutsideWindow
            );
        }
    }

    /// SW-042. The write comes before the first frame of an epoch, once per epoch,
    /// and forged frames cannot cause any.
    #[test]
    fn opening_an_epoch_is_recorded_once_and_only_for_authentic_frames() {
        let hop = TestHop::new(7);
        let log = Log::default();
        let mut node = node_logging_to(log.clone(), EpochWindow::starting_at(now()));
        let forged = TestHop::new(8).deposit(NOW, 1, b"");
        assert!(node.accept(now(), &forged[..], &mut rng()).is_err());
        assert_eq!(log.entries(), []);
        for unique in 1..4 {
            assert!(node.accept(now(), &hop.deposit(NOW, unique, b"")[..], &mut rng()).is_ok());
        }
        assert_eq!(log.entries(), [NOW]);
        let late = hop.deposit(NOW, 4, b"");
        assert!(node.accept(after_now(0), &late[..], &mut rng()).is_ok());
        assert_eq!(log.entries(), [NOW, at(1)]);
    }

    struct BrokenLog;

    impl EpochLog for BrokenLog {
        fn record_opened(&mut self, _: Epoch) -> Result<(), EpochLogUnavailable> {
            Err(EpochLogUnavailable)
        }
    }

    /// Failing to write must not burn the tag either: the frame may come again.
    #[test]
    fn no_frame_is_accepted_while_the_epoch_log_is_broken() {
        let window = EpochWindow::starting_at(now());
        let mut node = NodeIngress::new(NODE, TestHop::new(7), guard(1), BrokenLog, window);
        let wire = TestHop::new(7).deposit(NOW, 1, b"x");
        for _ in 0..2 {
            assert_eq!(
                reason(node.accept(now(), &wire[..], &mut rng())),
                DiscardReason::EpochLog(EpochLogUnavailable)
            );
        }
        assert_eq!(node.replay_guard().remembered(), 0);
    }

    struct BrokenStore;

    impl ReplayGuard for BrokenStore {
        fn register(&mut self, _: Epoch, _: ReplayTag) -> Result<(), ReplayError> {
            Err(ReplayError::Unavailable)
        }
        fn forget_before(&mut self, _: Epoch) {}
    }

    /// SW-043 (trap M05). One frame per cause. Inside the node the causes differ; the
    /// text that could end up in a reply or in a generic log does not.
    #[test]
    fn every_discard_cause_looks_the_same_from_outside() {
        let hop = TestHop::new(7);
        let good = hop.deposit(NOW, 1, b"x");
        let with = |offset: usize, value: u8| {
            let mut wire = good.clone();
            wire[offset] = value;
            wire
        };
        let mut node = node();
        node.accept(now(), &good[..], &mut rng()).unwrap();

        let discards = [
            node.accept(now(), &[], &mut rng()),
            node.accept(now(), &with(1, 2)[..], &mut rng()),
            node.accept(now(), &with(1, 3)[..], &mut rng()),
            node.accept(now(), &with(1, 4)[..], &mut rng()),
            node.accept(now(), &hop.deposit(at(1), 1, b"")[..], &mut rng()),
            node.accept(now(), &with(PREFIX_LEN, 0)[..], &mut rng()),
            node.accept(now(), &with(HEADER_AT, 1)[..], &mut rng()),
            node.accept(now(), &good[..], &mut rng()),
            node_with(BrokenStore, now()).accept(now(), &good[..], &mut rng()),
        ]
        .map(Result::unwrap_err);

        assert_eq!(
            discards.each_ref().map(Discarded::reason),
            [
                DiscardReason::Frame(FrameError::WrongLength { actual: 0 }),
                DiscardReason::WrongKind,
                DiscardReason::WrongKind,
                DiscardReason::WrongKind,
                DiscardReason::OutsideWindow,
                DiscardReason::NotForThisNode,
                FORGED,
                REPLAYED,
                DiscardReason::Replay(ReplayError::Unavailable),
            ]
        );
        let outside: HashSet<_> = discards.iter().map(|d| format!("{d} / {d:?}")).collect();
        assert_eq!(outside, HashSet::from(["frame discarded / Discarded".to_owned()]));
        assert!(discards.iter().all(|d| std::error::Error::source(d).is_none()));
    }

    #[test]
    fn debug_output_never_shows_route_or_request() {
        let hop = TestHop::new(7);
        let mut node = node();
        let forward = node.accept(now(), &hop.seal_transit(NOW, 1, 1)[..], &mut rng()).unwrap();
        let delivery = node.accept(now(), &hop.deposit(NOW, 2, b"x")[..], &mut rng()).unwrap();
        assert_eq!(format!("{forward:?}"), "Forward(Forward(<redacted>))");
        assert_eq!(
            format!("{delivery:?}"),
            "Deliver(Delivery { epoch: Epoch(1000), request: Request(Plaintext(<redacted>)) })"
        );
        let reply = node.accept(now(), &hop.seal_reply(NOW, 3)[..], &mut rng()).unwrap();
        assert_eq!(format!("{reply:?}"), "DeliverToClient(<redacted>)");
    }

    #[test]
    fn debug_output_never_shows_what_a_mailbox_received() {
        let wire = TestHop::new(7).deposit(NOW, 1, b"x");
        let parts = delivered(node().accept(now(), &wire[..], &mut rng())).into_parts().unwrap();
        assert_eq!(format!("{parts:?}"), "RequestParts(<redacted>)");
    }

    /// The outcome for a request in a frame of `NOW` with these bytes.
    fn opened(plaintext: &[u8; REQUEST_LEN]) -> Result<RequestParts, SurbOfAnotherEpoch> {
        let wire = TestHop::new(7).seal(NOW, 1, plaintext);
        delivered(node().accept(now(), &wire[..], &mut rng())).into_parts()
    }

    /// SW-047. The epoch before, the one after, and every single bit. Neither the
    /// command nor the reply block comes out.
    #[test]
    fn a_surb_of_another_epoch_makes_command_and_surb_unreachable() {
        assert!(opened(request(NOW, Command::Deposit, b"x").as_bytes()).is_ok());
        let neighbours = [0, 999, 1_001, u32::MAX];
        for epoch in neighbours.into_iter().chain((0..32).map(|bit| NOW.get() ^ (1 << bit))) {
            let mut plaintext = *request(NOW, Command::Deposit, b"x").as_bytes();
            plaintext[4..8].copy_from_slice(&epoch.to_be_bytes());
            assert_eq!(opened(&plaintext).err(), Some(SurbOfAnotherEpoch), "epoch {epoch}");
        }
    }

    /// SW-047 comes before SW-037: a malformed request gets a refusal only if its
    /// reply block may be used.
    #[test]
    fn a_malformed_request_with_a_foreign_surb_gets_no_answer() {
        let mut plaintext = *request(NOW, Command::Deposit, b"x").as_bytes();
        plaintext[0] = 0xff;
        assert_eq!(opened(&plaintext).unwrap().command, Err(MalformedRequest));
        plaintext[4..8].copy_from_slice(&at(1).get().to_be_bytes());
        assert_eq!(opened(&plaintext).err(), Some(SurbOfAnotherEpoch));
    }

    /// What counts is the epoch of the frame. By the clock of the mailbox it is
    /// already the next one.
    #[test]
    fn the_surb_is_compared_with_the_frame_and_not_with_the_clock() {
        let hop = TestHop::new(7);
        for (epoch, accepted) in [(NOW, true), (at(1), false)] {
            let plaintext = *request(epoch, Command::Fetch, b"").as_bytes();
            let wire = hop.seal(NOW, 1, &plaintext);
            let delivery = delivered(node().accept(after_now(899), &wire[..], &mut rng()));
            assert_eq!(delivery.into_parts().is_ok(), accepted);
        }
    }

    /// SW-035. Nothing of the header that arrived reaches the client's link: the
    /// gateway's neighbour could otherwise mark a reply for whoever watches there.
    /// The two copies come from one generator, so equal filler is reused filler.
    #[test]
    fn a_reply_carries_only_new_filler_in_its_header() {
        let mut wire = TestHop::new(7).seal_reply(NOW, 1);
        wire[FILLER_AT..PAYLOAD_AT].fill(0xa5);
        let mut rng = rng();
        let [first, second] =
            [(); 2].map(|()| to_client(node().accept(now(), &wire[..], &mut rng)));
        for start in (HEADER_AT..PAYLOAD_AT).step_by(16) {
            let block = start..(start + 16).min(PAYLOAD_AT);
            assert!(first[block.clone()] != wire[block.clone()], "copied at {start}");
            assert!(first[block.clone()] != second[block.clone()], "repeated at {start}");
            assert!(first[block].iter().any(|byte| *byte != 0), "empty at {start}");
        }
    }

    /// Section 6.3: the gateway cannot see that a payload was changed. It must not
    /// pretend to: it delivers the changed one as it is, every bit of it.
    #[test]
    fn a_changed_payload_reaches_the_client_as_it_is() {
        let genuine = TestHop::new(7).seal_reply(NOW, 1);
        let untouched = to_client(node().accept(now(), &genuine[..], &mut rng()));
        assert!(untouched[PAYLOAD_AT..] == genuine[PAYLOAD_AT..]);
        for at in [0, 15, 16, 31, 32, 6_000, 11_575] {
            let changed = flipped(&genuine, (PAYLOAD_AT + at) * 8);
            let delivered = to_client(node().accept(now(), &changed[..], &mut rng()));
            assert!(delivered[PAYLOAD_AT..] == changed[PAYLOAD_AT..], "byte {at}");
        }
    }

    /// SW-034, SW-040. A reply passes the same barriers as every other frame.
    #[test]
    fn a_forged_or_replayed_reply_reaches_no_session() {
        let genuine = TestHop::new(7).seal_reply(NOW, 1);
        let mut node = node();
        let forged = flipped(&genuine, FILLER_AT * 8 - 1);
        assert_eq!(reason(node.accept(now(), &forged[..], &mut rng())), FORGED);
        assert!(node.accept(now(), &genuine[..], &mut rng()).is_ok());
        let disguised = flipped(&genuine, PAYLOAD_AT * 8);
        for copy in [&genuine, &disguised] {
            assert_eq!(reason(node.accept(now(), &copy[..], &mut rng())), REPLAYED);
        }
    }

    /// SW-030. What the gateway sends to a client is not valid between nodes.
    #[test]
    fn a_reply_for_a_client_does_not_enter_a_node() {
        let wire = TestHop::new(7).seal_reply(NOW, 1);
        let reply = to_client(node().accept(now(), &wire[..], &mut rng()));
        let returned = node().accept(now(), &reply[..], &mut rng());
        assert_eq!(reason(returned), DiscardReason::WrongKind);
    }
}
