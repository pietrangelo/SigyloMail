//! The node's admission pipeline end to end, with a real AEAD behind the port.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod support;

use std::{collections::HashSet, sync::Mutex, thread, time::Duration};

use sigylowire_core::{
    Admitted, AuthenticationFailed, BLOCK_LEN, Command, Delivery, DiscardReason, Discarded, Epoch,
    EpochWindow, FRAME_LEN, FrameError, NodeIngress, PREFIX_LEN, PaddedBlock, PaddingError,
    ROUTING_LEN, ReplayError, ReplayGuard, ReplayTag, encode_request,
};
use support::{NEXT_HOP, NOW, TestHop, guard, node};

const BODY_AT: usize = PREFIX_LEN + ROUTING_LEN;

fn at(offset: i32) -> Epoch {
    Epoch::new(NOW.get().checked_add_signed(offset).unwrap())
}

fn delivered(outcome: Result<Admitted, Discarded>) -> Delivery {
    match outcome.unwrap() {
        Admitted::Deliver(delivery) => delivery,
        Admitted::Forward(_) => panic!("expected a delivery"),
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
        (Command::Acknowledge, 3),
        (Command::EpochSync, 4),
    ];
    for (command, code) in commands {
        let block = encode_request(command, b"ciao").unwrap();
        assert_eq!(block.as_bytes()[..7], [0, 5, code, b'c', b'i', b'a', b'o']);
        let wire = hop.seal(NOW, u32::from(code), &block);
        let delivery = delivered(node.accept(NOW, &wire[..]));
        assert_eq!(delivery.epoch(), NOW);
        assert_eq!(delivery.command(), command);
        assert_eq!(delivery.payload(), b"ciao");
    }
}

#[test]
fn a_transit_frame_is_forwarded_once() {
    let wire = TestHop::new(7).seal_transit(NOW, 1);
    let mut node = node();
    match node.accept(NOW, &wire[..]).unwrap() {
        Admitted::Forward(forward) => {
            assert_eq!(forward.next, NEXT_HOP);
            assert_eq!(forward.delay, Duration::from_millis(250));
            assert_eq!(forward.wire.len(), FRAME_LEN);
        }
        Admitted::Deliver(_) => panic!("expected a forward"),
    }
    assert_eq!(reason(node.accept(NOW, &wire[..])), DiscardReason::Replay(ReplayError::Replayed));
}

#[test]
fn a_truncated_frame_is_discarded() {
    let wire = TestHop::new(7).request(NOW, 1, b"x");
    let actual = FRAME_LEN - 1;
    assert_eq!(
        reason(node().accept(NOW, &wire[..actual])),
        DiscardReason::Frame(FrameError::WrongLength { actual })
    );
}

/// Trappola D01. Exhaustive over every bit of the frame, against one node. Each change is
/// discarded and none of them stops the genuine frame from being accepted later.
#[test]
fn every_single_bit_flip_is_discarded_on_delivery_and_leaves_no_trace() {
    let mut wire = TestHop::new(7).request(NOW, 1, b"x");
    let mut node = node();
    for bit in 0..FRAME_LEN * 8 {
        wire[bit / 8] ^= 1 << (bit % 8);
        let reason = reason(node.accept(NOW, &wire[..]));
        wire[bit / 8] ^= 1 << (bit % 8);
        match bit / 8 {
            0..4 => assert!(matches!(reason, DiscardReason::Frame(_))),
            4..8 => assert!(matches!(
                reason,
                DiscardReason::OutsideWindow | DiscardReason::Authentication(_)
            )),
            _ => assert_eq!(reason, DiscardReason::Authentication(AuthenticationFailed)),
        }
    }
    assert!(node.accept(NOW, &wire[..]).is_ok());
}

/// Trappola D07. The known limit of Sphinx-like routing: a hop that only forwards vouches for
/// the header. A changed body travels on and is caught at the delivering hop.
#[test]
fn a_transit_hop_detects_a_flip_in_the_header_but_not_in_the_body() {
    let hop = TestHop::new(7);
    let mut header = hop.seal_transit(NOW, 1);
    header[BODY_AT - 1] ^= 1;
    let mut body = hop.seal_transit(NOW, 1);
    body[BODY_AT] ^= 1;
    let mut node = node();
    assert_eq!(
        reason(node.accept(NOW, &header[..])),
        DiscardReason::Authentication(AuthenticationFailed)
    );
    assert!(matches!(node.accept(NOW, &body[..]), Ok(Admitted::Forward(_))));
}

#[test]
fn a_replay_is_discarded_in_the_same_and_in_later_epochs() {
    let wire = TestHop::new(7).request(NOW, 1, b"x");
    let mut node = node();
    assert!(node.accept(NOW, &wire[..]).is_ok());
    for later in [0, 1] {
        assert_eq!(
            reason(node.accept(at(later), &wire[..])),
            DiscardReason::Replay(ReplayError::Replayed)
        );
    }
    for later in [2, 0, -1] {
        assert_eq!(reason(node.accept(at(later), &wire[..])), DiscardReason::OutsideWindow);
    }
}

#[test]
fn a_frame_for_another_epoch_or_hop_fails_authentication_not_replay() {
    let mut moved = TestHop::new(7).request(NOW, 1, b"x");
    moved[4..8].copy_from_slice(&at(1).get().to_be_bytes());
    let foreign = TestHop::new(8).request(NOW, 1, b"x");
    for wire in [moved, foreign] {
        assert_eq!(
            reason(node().accept(NOW, &wire[..])),
            DiscardReason::Authentication(AuthenticationFailed)
        );
    }
}

#[test]
fn frames_are_accepted_in_any_order_within_the_window() {
    let hop = TestHop::new(7);
    let mut node = node();
    let order = [(1, 5), (-1, 0), (0, 3), (0, 1), (1, 4), (0, 2)];
    for (epoch, unique) in order {
        let wire = hop.request(at(epoch), unique, &unique.to_be_bytes());
        assert_eq!(delivered(node.accept(NOW, &wire[..])).payload(), unique.to_be_bytes());
    }
    for (epoch, unique) in order {
        let wire = hop.request(at(epoch), unique, &unique.to_be_bytes());
        assert_eq!(
            reason(node.accept(NOW, &wire[..])),
            DiscardReason::Replay(ReplayError::Replayed)
        );
    }
}

#[test]
fn epochs_outside_the_window_are_discarded() {
    let hop = TestHop::new(7);
    for offset in [-2, 2] {
        let wire = hop.request(at(offset), 1, b"");
        assert_eq!(reason(node().accept(NOW, &wire[..])), DiscardReason::OutsideWindow);
    }
}

/// Memory stays bounded because advancing the clock forgets closed epochs.
#[test]
fn advancing_the_clock_frees_capacity() {
    let hop = TestHop::new(7);
    let mut node = NodeIngress::new(TestHop::new(7), guard(1), EpochWindow::starting_at(NOW));
    for offset in 0..10 {
        let [first, second] = [1, 2].map(|unique| hop.request(at(offset), unique, b""));
        assert!(node.accept(at(offset), &first[..]).is_ok());
        assert_eq!(
            reason(node.accept(at(offset), &second[..])),
            DiscardReason::Replay(ReplayError::Full)
        );
        assert!(node.replay_guard().remembered() <= 2);
    }
}

/// Trappola D02.
#[test]
fn concurrent_copies_of_one_frame_are_accepted_once() {
    let wire = TestHop::new(7).request(NOW, 1, b"x");
    let node = Mutex::new(node());
    let accepted = thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| node.lock().unwrap().accept(NOW, &wire[..]).is_ok()))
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

/// Trappola M05. One frame per cause. Inside the node the causes differ; the text that could
/// end up in a reply or in a generic error log does not.
#[test]
fn every_discard_cause_looks_the_same_from_outside() {
    let hop = TestHop::new(7);
    let mut bad_padding = PaddedBlock::zeroed();
    bad_padding.as_mut_bytes()[BLOCK_LEN - 1] = 1;
    let good = hop.request(NOW, 1, b"x");
    let mut tampered = good.clone();
    tampered[FRAME_LEN - 1] ^= 1;
    let content = |bytes: &[u8]| PaddedBlock::pad(bytes).unwrap();
    let mut node = node();
    node.accept(NOW, &good[..]).unwrap();
    let mut broken = NodeIngress::new(TestHop::new(7), BrokenStore, EpochWindow::starting_at(NOW));

    let discards = [
        node.accept(NOW, &[]),
        node.accept(NOW, &hop.request(at(5), 1, b"")[..]),
        node.accept(NOW, &tampered[..]),
        node.accept(NOW, &good[..]),
        node.accept(NOW, &hop.seal(NOW, 2, &bad_padding)[..]),
        node.accept(NOW, &hop.seal(NOW, 3, &content(&[]))[..]),
        node.accept(NOW, &hop.seal(NOW, 4, &content(&[0]))[..]),
        node.accept(NOW, &hop.seal(NOW, 5, &content(&[5]))[..]),
        broken.accept(NOW, &good[..]),
    ]
    .map(Result::unwrap_err);

    assert_eq!(
        discards.each_ref().map(Discarded::reason),
        [
            DiscardReason::Frame(FrameError::WrongLength { actual: 0 }),
            DiscardReason::OutsideWindow,
            DiscardReason::Authentication(AuthenticationFailed),
            DiscardReason::Replay(ReplayError::Replayed),
            DiscardReason::Padding(PaddingError::Malformed),
            DiscardReason::UnknownCommand,
            DiscardReason::UnknownCommand,
            DiscardReason::UnknownCommand,
            DiscardReason::Replay(ReplayError::Unavailable),
        ]
    );
    let outside: HashSet<_> = discards.iter().map(|d| format!("{d} / {d:?}")).collect();
    assert_eq!(outside.len(), 1);
    assert!(discards.iter().all(|d| std::error::Error::source(d).is_none()));
}

#[test]
fn debug_output_never_shows_route_or_request() {
    let hop = TestHop::new(7);
    let mut node = node();
    let forward = node.accept(NOW, &hop.seal_transit(NOW, 1)[..]).unwrap();
    let delivery = node.accept(NOW, &hop.request(NOW, 2, b"x")[..]).unwrap();
    assert_eq!(format!("{forward:?}"), "Forward(Forward(<redacted>))");
    assert_eq!(format!("{delivery:?}"), "Deliver(Delivery(<redacted>))");
}
