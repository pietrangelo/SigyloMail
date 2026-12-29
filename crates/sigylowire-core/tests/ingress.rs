//! The node's admission pipeline end to end, with a real AEAD behind the port.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod support;

use std::{cell::Cell, collections::HashSet, rc::Rc, sync::Mutex, thread, time::Duration};

use sigylowire_core::{
    Action, Admitted, AuthenticationFailed, Command, DiscardReason, Discarded, Epoch, EpochWindow,
    FRAME_LEN, Frame, FrameError, FrameOpener, HEADER_LAYER_LEN, HEADER_LEN, HopDelay,
    MalformedRequest, NODE_ID_LEN, NodeIngress, Opened, PREFIX_LEN, ReplayError, ReplayGuard,
    ReplayTag, Request, SURB_LEN, UnixTime,
};
use support::{
    HOP_DELAY_MS, NEXT_HOP, NODE, NOW, TestHop, Wire, guard, middle_of, node, node_with, request,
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

fn delivered(outcome: Result<Admitted, Discarded>) -> (Epoch, Request) {
    match outcome.unwrap() {
        Admitted::Deliver { epoch, request } => (epoch, request),
        Admitted::Forward(_) => panic!("expected a delivery"),
    }
}

fn flipped(wire: &Wire, bit: usize) -> Wire {
    let mut wire = wire.clone();
    wire[bit / 8] ^= 1 << (bit % 8);
    wire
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
        let sent = request(command, b"ciao");
        assert_eq!(sent.as_bytes()[..5], [code, 0, 0, 0, 0x33]);
        let wire = hop.seal(NOW, u32::from(code), sent.as_bytes());
        let (epoch, received) = delivered(node.accept(now(), &wire[..]));
        assert_eq!(epoch, NOW);
        assert_eq!(received.command(), Ok(command));
        assert!(received.surb() == [0x33; SURB_LEN]);
        assert_eq!(received.body()[..5], *b"ciao\0");
        assert!(received.as_bytes() == sent.as_bytes());
    }
}

/// SW-037. The mailbox must answer these with a refusal, so the reply block survives.
#[test]
fn a_malformed_request_is_delivered_with_its_reply_block() {
    let hop = TestHop::new(7);
    let mut node = node();
    for (unique, (offset, value)) in (0..).zip([(0, 0), (0, 5), (1, 1), (2, 1), (3, 1)]) {
        let mut plaintext = *request(Command::Fetch, b"").as_bytes();
        plaintext[offset] = value;
        let wire = hop.seal(NOW, unique, &plaintext);
        let (_, received) = delivered(node.accept(now(), &wire[..]));
        assert_eq!(received.command(), Err(MalformedRequest));
        assert!(received.surb() == [0x33; SURB_LEN]);
    }
}

#[test]
fn a_transit_frame_is_forwarded_once() {
    let wire = TestHop::new(7).seal_transit(NOW, 1);
    let mut node = node();
    match node.accept(now(), &wire[..]).unwrap() {
        Admitted::Forward(forward) => {
            assert_eq!(forward.next, NEXT_HOP);
            assert_eq!(Some(forward.delay), HopDelay::from_millis(HOP_DELAY_MS));
            assert!(forward.wire == wire);
        }
        Admitted::Deliver { .. } => panic!("expected a forward"),
    }
    assert_eq!(reason(node.accept(now(), &wire[..])), REPLAYED);
}

#[test]
fn a_truncated_frame_is_discarded() {
    let wire = TestHop::new(7).deposit(NOW, 1, b"x");
    let actual = FRAME_LEN - 1;
    assert_eq!(
        reason(node().accept(now(), &wire[..actual])),
        DiscardReason::Frame(FrameError::WrongLength { actual })
    );
}

/// SW-030, SW-031, SW-034, SW-040 (trappola D01). Exhaustive over every bit of
/// prefix, destination and own header layer: a flip is discarded and leaves no
/// trace, so the genuine frame is still accepted afterwards.
#[test]
fn a_flip_in_any_authenticated_bit_is_discarded_and_burns_nothing() {
    let genuine = TestHop::new(7).deposit(NOW, 1, b"x");
    let mut node = node();
    for bit in 0..FILLER_AT * 8 {
        let reason = reason(node.accept(now(), &flipped(&genuine, bit)[..]));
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
    assert!(node.accept(now(), &genuine[..]).is_ok());
}

/// SW-035. The filler is authenticated by nobody, so changing it is not detected.
/// It must not make a second copy look new either. Exhaustive over its bits.
#[test]
fn a_flip_in_the_filler_does_not_make_a_copy_look_new() {
    let genuine = TestHop::new(7).deposit(NOW, 1, b"x");
    let mut node = node();
    assert!(node.accept(now(), &flipped(&genuine, FILLER_AT * 8)[..]).is_ok());
    for bit in FILLER_AT * 8..PAYLOAD_AT * 8 {
        assert_eq!(reason(node.accept(now(), &flipped(&genuine, bit)[..])), REPLAYED);
    }
}

/// SW-036. Exhaustive over the payload, at the last hop. Each copy is authentic
/// up to its header, so each needs a node that has not seen the frame.
#[test]
fn a_flip_in_any_payload_bit_is_discarded_on_delivery() {
    let genuine = TestHop::new(7).deposit(NOW, 1, b"x");
    for bit in PAYLOAD_AT * 8..FRAME_LEN * 8 {
        assert_eq!(reason(node().accept(now(), &flipped(&genuine, bit)[..])), FORGED);
    }
}

/// The order of section 6.7: the tag is registered before the payload is opened.
#[test]
fn a_copy_with_a_changed_payload_burns_the_tag() {
    let genuine = TestHop::new(7).deposit(NOW, 1, b"x");
    let mut node = node();
    assert_eq!(reason(node.accept(now(), &flipped(&genuine, PAYLOAD_AT * 8)[..])), FORGED);
    assert_eq!(reason(node.accept(now(), &genuine[..])), REPLAYED);
}

/// SW-036 (trappola D07). The known limit of layered routing: a hop that only forwards
/// vouches for its header. A changed payload travels on until the last hop.
#[test]
fn a_transit_hop_detects_a_flip_in_the_header_but_not_in_the_payload() {
    let hop = TestHop::new(7);
    let mut header = hop.seal_transit(NOW, 1);
    header[FILLER_AT - 1] ^= 1;
    let mut payload = hop.seal_transit(NOW, 1);
    payload[PAYLOAD_AT] ^= 1;
    let mut node = node();
    assert_eq!(reason(node.accept(now(), &header[..])), FORGED);
    assert!(matches!(node.accept(now(), &payload[..]), Ok(Admitted::Forward(_))));
}

#[test]
fn a_replay_is_discarded_until_its_epoch_closes_and_after() {
    let wire = TestHop::new(7).deposit(NOW, 1, b"x");
    let mut node = node();
    assert!(node.accept(now(), &wire[..]).is_ok());
    for time in [now(), after_now(0), after_now(899)] {
        assert_eq!(reason(node.accept(time, &wire[..])), REPLAYED);
    }
    // The last instant is in the past: a clock set back reopens nothing.
    for time in [after_now(900), now()] {
        assert_eq!(reason(node.accept(time, &wire[..])), DiscardReason::OutsideWindow);
    }
}

#[test]
fn a_frame_moved_to_another_open_epoch_or_key_is_a_forgery_not_a_replay() {
    let mut moved = TestHop::new(7).deposit(at(-1), 1, b"x");
    let mut node = node_with(guard(8), start_of_now());
    assert!(node.accept(start_of_now(), &moved[..]).is_ok());
    moved[4..8].copy_from_slice(&NOW.get().to_be_bytes());
    let foreign = TestHop::new(8).deposit(NOW, 1, b"x");
    for wire in [moved, foreign] {
        assert_eq!(reason(node.accept(start_of_now(), &wire[..])), FORGED);
    }
}

#[test]
fn frames_are_accepted_in_any_order_within_the_window() {
    let hop = TestHop::new(7);
    let mut node = node_with(guard(8), start_of_now());
    let frames = [(0, 5), (-1, 0), (0, 3), (-1, 1), (0, 4), (0, 2)]
        .map(|(epoch, unique)| (unique, hop.deposit(at(epoch), unique, &unique.to_be_bytes())));
    for (unique, wire) in &frames {
        let (_, request) = delivered(node.accept(start_of_now(), &wire[..]));
        assert_eq!(request.body()[..4], unique.to_be_bytes());
    }
    for (_, wire) in &frames {
        assert_eq!(reason(node.accept(start_of_now(), &wire[..])), REPLAYED);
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
        assert!(node.accept(time, &first[..]).is_ok());
        assert_eq!(
            reason(node.accept(time, &second[..])),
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
    let mut node = NodeIngress::new(NODE, spy.clone(), guard(1), window);
    assert!(node.accept(middle_of(at(3)), &[]).is_err());
    assert_eq!(spy.oldest_key.get(), Some(at(3)));
}

/// SW-032. Frames that public fields already rule out cost no private-key work.
#[test]
fn no_key_is_used_for_another_node_another_link_or_a_closed_epoch() {
    let spy = Spy::default();
    let window = EpochWindow::starting_at(now());
    let mut node = NodeIngress::new(NODE, spy.clone(), guard(1), window);
    let genuine = TestHop::new(7).deposit(NOW, 1, b"x");
    for bit in (0..HEADER_AT).map(|byte| byte * 8) {
        assert!(node.accept(now(), &flipped(&genuine, bit)[..]).is_err());
    }
    assert_eq!(spy.headers_opened.get(), 0);
    assert!(node.accept(now(), &genuine[..]).is_err());
    assert_eq!(spy.headers_opened.get(), 1);
}

/// SW-044.
#[test]
fn a_hop_delay_never_exceeds_the_maximum() {
    assert_eq!(HopDelay::from_millis(600_000).unwrap().get(), Duration::from_secs(600));
    assert_eq!(HopDelay::from_millis(600_001), None);
}

/// SW-041. Trappola D02.
#[test]
fn concurrent_copies_of_one_frame_are_accepted_once() {
    let wire = TestHop::new(7).deposit(NOW, 1, b"x");
    let node = Mutex::new(node());
    let accepted = thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| node.lock().unwrap().accept(now(), &wire[..]).is_ok()))
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).filter(|ok| *ok).count()
    });
    assert_eq!(accepted, 1);
}

struct BrokenStore;

impl ReplayGuard for BrokenStore {
    fn register(&mut self, _: Epoch, _: ReplayTag) -> Result<(), ReplayError> {
        Err(ReplayError::Unavailable)
    }
    fn forget_before(&mut self, _: Epoch) {}
}

/// SW-043 (trappola M05). One frame per cause. Inside the node the causes differ; the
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
    node.accept(now(), &good[..]).unwrap();

    let discards = [
        node.accept(now(), &[]),
        node.accept(now(), &with(1, 2)[..]),
        node.accept(now(), &with(1, 3)[..]),
        node.accept(now(), &with(1, 4)[..]),
        node.accept(now(), &hop.deposit(at(1), 1, b"")[..]),
        node.accept(now(), &with(PREFIX_LEN, 0)[..]),
        node.accept(now(), &with(HEADER_AT, 1)[..]),
        node.accept(now(), &good[..]),
        node_with(BrokenStore, now()).accept(now(), &good[..]),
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
    let forward = node.accept(now(), &hop.seal_transit(NOW, 1)[..]).unwrap();
    let delivery = node.accept(now(), &hop.deposit(NOW, 2, b"x")[..]).unwrap();
    assert_eq!(format!("{forward:?}"), "Forward(Forward(<redacted>))");
    assert_eq!(
        format!("{delivery:?}"),
        "Deliver { epoch: Epoch(1000), request: Request(Plaintext(<redacted>)) }"
    );
}
