//! The use cases with a fake suite: which calls they make, in which order, with
//! which arguments. Real cryptography is in the tests of `sigylowire-crypto`.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::rc::{Rc, Weak};

use sigylowire_core::{
    Action, Admitted, AuthenticationFailed, Command, Delivery, DiscardReason, EPOCH_SECONDS, Epoch,
    EpochKeys, EpochWindow, FRAME_LEN, Frame, FrameOpener, HEADER_LAYER_LEN, HopDelay,
    InMemoryReplayGuard, KeyRefused, Kind, NodeId, NodeIngress, PAYLOAD_LEN, PREFIX_LEN,
    REQUEST_BODY_LEN, Request, RequestParts, SURB_LEN, Surb, UnixTime,
};

use super::{
    builder::{FrameBuilder, OutgoingFrame},
    fakes::{ByTheBook, Call, FakePrivateKey, FakeRng, FakeSuite, Lie, NoLog, Tags},
    opener::{LayerInstructions, LayerOpener},
    ports::SuiteFailure,
};
use crate::core::{
    layer::{KEM_CIPHERTEXT_LEN, ROUTING_LEN},
    position::HopPosition,
    route::{EdgeHop, MixHop, Route},
};

mod replies;

const NOW: Epoch = Epoch::new(1_000);
const PREFIX: [u8; PREFIX_LEN] = [1, 1, 1, 0, 0, 0, 0x03, 0xe8];
const DELAYS: [u32; 3] = [10, 2_000, 300_000];
const HEADER_AT: usize = PREFIX_LEN + 32;
const PAYLOAD_AT: usize = FRAME_LEN - PAYLOAD_LEN;
const FORGED: DiscardReason = DiscardReason::Authentication(AuthenticationFailed);

type Wire = Box<[u8; FRAME_LEN]>;
type Node = NodeIngress<LayerOpener<FakeSuite>, InMemoryReplayGuard, NoLog>;

fn id(position: HopPosition) -> NodeId {
    NodeId::new([0x10 + position.index(); 32])
}

fn key(position: HopPosition) -> [u8; 32] {
    [0x20 + position.index(); 32]
}

fn private_key(position: HopPosition) -> FakePrivateKey {
    FakePrivateKey { bytes: key(position), alive: Rc::new(()) }
}

fn route() -> Route<[u8; 32]> {
    let [first, second, third, edge] = HopPosition::ALL;
    let mix = |position, millis| MixHop {
        id: id(position),
        key: key(position),
        delay: HopDelay::from_millis(millis).unwrap(),
    };
    Route::new(
        [mix(first, DELAYS[0]), mix(second, DELAYS[1]), mix(third, DELAYS[2])],
        EdgeHop { id: id(edge), key: key(edge) },
    )
    .unwrap()
}

fn request() -> Request {
    request_in(NOW)
}

/// The same, with a reply block of `epoch`.
fn request_in(epoch: Epoch) -> Request {
    let mut surb = [0x33; SURB_LEN];
    surb[..4].copy_from_slice(&epoch.get().to_be_bytes());
    Request::new(Command::Deposit, Surb::from_bytes(&surb), &[0x44; REQUEST_BODY_LEN])
}

/// What was sent, put together again from what a mailbox can take out.
fn reassembled(delivery: Delivery) -> Request {
    let RequestParts { command, surb, body } = delivery.into_parts().unwrap();
    Request::new(command.unwrap(), surb, body.as_bytes())
}

fn wrap(suite: &FakeSuite) -> OutgoingFrame {
    FrameBuilder::new(suite.clone()).wrap(&route(), request(), &mut FakeRng::default()).unwrap()
}

/// The node at `position`, with its key for `NOW`.
fn opener(suite: &FakeSuite, position: HopPosition) -> LayerOpener<FakeSuite> {
    let mut opener = LayerOpener::new(suite.clone(), id(position), position);
    opener.install_key(NOW, private_key(position)).unwrap();
    opener
}

fn now() -> UnixTime {
    UnixTime::from_seconds(u64::from(NOW.get()) * EPOCH_SECONDS + EPOCH_SECONDS / 2)
}

fn node(suite: &FakeSuite, position: HopPosition) -> Node {
    let guard = InMemoryReplayGuard::new(64.try_into().unwrap());
    let window = EpochWindow::starting_at(now());
    NodeIngress::new(id(position), opener(suite, position), guard, NoLog, window)
}

/// The frame as the node at `position` receives it, carried there by honest
/// nodes that use a suite of their own.
fn wire_at(position: HopPosition) -> Wire {
    let suite = FakeSuite::default();
    let mut wire = wrap(&suite).wire;
    for passed in HopPosition::ALL.into_iter().take_while(|passed| *passed != position) {
        wire = match node(&suite, passed).accept(now(), &wire[..], &mut FakeRng::default()) {
            Ok(Admitted::Forward(forward)) => forward.wire,
            other => panic!("the genuine frame stopped at {passed:?}: {other:?}"),
        };
    }
    wire
}

/// What the specification says about the layer that `position` finds in `wire`.
fn by_the_book(wire: &Wire, position: HopPosition) -> ByTheBook {
    let ciphertext = wire[HEADER_AT..HEADER_AT + KEM_CIPHERTEXT_LEN].try_into().unwrap();
    ByTheBook::new(&key(position), ciphertext, PREFIX, id(position), position)
}

/// Opens the header and passes the replay check. Returns the tag too.
fn open(
    opener: &LayerOpener<FakeSuite>,
    wire: &Wire,
) -> Result<([u8; 32], LayerInstructions), AuthenticationFailed> {
    let opened = opener.open_header(&Frame::parse(&wire[..]).unwrap())?;
    let mut tags = Tags::default();
    let instructions = opened.accept(&mut tags).unwrap();
    assert_eq!(tags.0[0].0, NOW);
    Ok((tags.0[0].1, instructions))
}

fn derivations(calls: &[Call]) -> Vec<Call> {
    let mut found: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(call, Call::Extract { .. } | Call::Digest { .. } | Call::Expand { .. })
        })
        .cloned()
        .collect();
    found.sort_by_key(|call| format!("{call:?}"));
    found
}

#[test]
fn a_request_crosses_three_mixes_and_reaches_its_mailbox() {
    let suite = FakeSuite::default();
    let OutgoingFrame { first_hop, mut wire } = wrap(&suite);
    assert_eq!(first_hop, id(HopPosition::First));
    let [mixes @ .., edge] = HopPosition::ALL;
    for (position, (next, millis)) in mixes
        .into_iter()
        .zip([HopPosition::Second, HopPosition::Third, edge].into_iter().zip(DELAYS))
    {
        let admitted = node(&suite, position).accept(now(), &wire[..], &mut FakeRng::default());
        let Ok(Admitted::Forward(forward)) = admitted else {
            panic!("{position:?}: {admitted:?}");
        };
        assert_eq!(forward.next, id(next));
        assert_eq!(Some(forward.delay), HopDelay::from_millis(millis));
        wire = forward.wire;
    }
    let admitted = node(&suite, edge).accept(now(), &wire[..], &mut FakeRng::default());
    let Ok(Admitted::Deliver(delivery)) = admitted else {
        panic!("{admitted:?}");
    };
    assert_eq!(delivery.epoch(), NOW);
    assert!(reassembled(delivery).as_bytes() == request().as_bytes());
}

/// SW-033. One new encapsulation per node, from the edge back to the first mix,
/// and nothing else that depends on the generator.
#[test]
fn a_frame_takes_four_draws_from_the_edge_back_to_the_first_mix() {
    let suite = FakeSuite::default();
    let mut rng = FakeRng::default();
    let _ = FrameBuilder::new(suite.clone()).wrap(&route(), request(), &mut rng);
    assert_eq!(rng.fills, [64; 4]);
    let encapsulated: Vec<_> = suite
        .take_calls()
        .into_iter()
        .filter(|call| matches!(call, Call::Encapsulate { .. }))
        .collect();
    let expected: Vec<_> = HopPosition::ALL
        .into_iter()
        .rev()
        .enumerate()
        .map(|(i, position)| Call::Encapsulate {
            to: key(position),
            draw: FakeRng::draw(i).to_vec(),
        })
        .collect();
    assert_eq!(encapsulated, expected);
}

/// SW-021, SW-047. Prefix, keys and reply block say the same epoch, whichever it
/// is, so every node opens the frame and the mailbox can open the request.
#[test]
fn a_request_travels_in_the_epoch_of_its_reply_block() {
    for epoch in [1, 999, 1_000, 1_001, 0x0102_0304, u32::MAX].map(Epoch::new) {
        let suite = FakeSuite::default();
        let mut rng = FakeRng::default();
        let sent = FrameBuilder::new(suite.clone()).wrap(&route(), request_in(epoch), &mut rng);
        let mut wire = sent.unwrap().wire;
        let prefix = [&[1, 1, 1, 0][..], &epoch.get().to_be_bytes()].concat();
        assert_eq!(wire[..PREFIX_LEN], prefix);
        let labels = [&b"header"[..], b"payload", b"replay"];
        let contexts: Vec<_> = suite
            .take_calls()
            .into_iter()
            .filter_map(|call| match call {
                Call::Expand { info, .. } => {
                    labels.iter().find_map(|label| info.strip_prefix(*label).map(<[u8]>::to_vec))
                }
                _ => None,
            })
            .collect();
        assert_eq!(contexts.len(), 12);
        assert!(contexts.iter().all(|context| context.starts_with(&prefix)));

        let clock = UnixTime::from_seconds(u64::from(epoch.get()) * EPOCH_SECONDS + 1_800);
        let [mixes @ .., edge] = HopPosition::ALL.map(|position| {
            let mut opener = LayerOpener::new(suite.clone(), id(position), position);
            opener.install_key(epoch, private_key(position)).unwrap();
            let guard = InMemoryReplayGuard::new(64.try_into().unwrap());
            NodeIngress::new(id(position), opener, guard, NoLog, EpochWindow::starting_at(clock))
        });
        for mut mix in mixes {
            let Ok(Admitted::Forward(forward)) = mix.accept(clock, &wire[..], &mut rng) else {
                panic!("{epoch:?}: not forwarded");
            };
            wire = forward.wire;
        }
        let mut mailbox = edge;
        let Ok(Admitted::Deliver(delivery)) = mailbox.accept(clock, &wire[..], &mut rng) else {
            panic!("{epoch:?}: not delivered");
        };
        assert_eq!(delivery.epoch(), epoch);
        assert!(reassembled(delivery).as_bytes() == request_in(epoch).as_bytes());
    }
}

/// Section 6.2, labels, context and lengths, and nothing derived besides.
#[test]
fn a_node_derives_its_keys_as_in_the_specification() {
    for position in HopPosition::ALL {
        let wire = wire_at(position);
        let book = by_the_book(&wire, position);
        let suite = FakeSuite::default();
        let (tag, instructions) = open(&opener(&suite, position), &wire).unwrap();
        assert_eq!(derivations(&suite.take_calls()), derivations(&book.derivations));
        assert_eq!(tag, book.replay);
        drop(instructions);
    }
}

/// The builder must use the same context, layer by layer: exactly four
/// derivations like those of the nodes.
#[test]
fn the_sender_derives_the_keys_of_every_node() {
    let suite = FakeSuite::default();
    let _ = wrap(&suite);
    let calls = suite.take_calls();
    let expected: Vec<_> = HopPosition::ALL
        .into_iter()
        .flat_map(|position| by_the_book(&wire_at(position), position).derivations)
        .collect();
    assert_eq!(derivations(&calls), derivations(&expected));
}

/// Encrypt-then-MAC over `prefix | ciphertext | sealed`, from the edge outwards.
#[test]
fn every_layer_seals_the_routing_and_all_the_layers_after_it() {
    let suite = FakeSuite::default();
    let _ = wrap(&suite);
    let sealed: Vec<_> = suite
        .take_calls()
        .into_iter()
        .filter_map(|call| match call {
            Call::Seal { enc, mac, ad, body } => Some((enc, mac, ad, body)),
            _ => None,
        })
        .collect();
    assert_eq!(sealed.len(), 4);
    let [first, second, third, edge] = HopPosition::ALL;
    for ((position, next), (enc, mac, ad, body)) in
        [(edge, None), (third, Some(edge)), (second, Some(third)), (first, Some(second))]
            .into_iter()
            .zip(sealed)
    {
        let book = by_the_book(&wire_at(position), position);
        assert_eq!((enc, mac), (book.enc, book.mac));
        assert!(ad == book.associated_data());
        let (routing, next_layers) = body.split_at(ROUTING_LEN);
        assert!(routing == routing_of(position));
        let expected_len = HEADER_LAYER_LEN * (4 - usize::from(position.index()));
        assert_eq!(next_layers.len(), expected_len);
        if let Some(next) = next {
            assert!(next_layers == &wire_at(next)[HEADER_AT..HEADER_AT + expected_len]);
        }
    }
}

/// Routing bytes that an honest sender writes for `position`.
fn routing_of(position: HopPosition) -> [u8; ROUTING_LEN] {
    let [_, second, third, edge] = HopPosition::ALL;
    let (command, millis, next) = match position {
        HopPosition::First => (1, DELAYS[0], id(second)),
        HopPosition::Second => (1, DELAYS[1], id(third)),
        HopPosition::Third => (1, DELAYS[2], id(edge)),
        HopPosition::Edge => return [&[2][..], &[0; ROUTING_LEN - 1]].concat().try_into().unwrap(),
    };
    [&[command, 0, 0, 0][..], &u32::to_be_bytes(millis), next.as_bytes()]
        .concat()
        .try_into()
        .unwrap()
}

/// Section 6.3: `zero (16) | request` under four layers, the edge's innermost.
#[test]
fn the_payload_is_encrypted_from_the_edge_outwards() {
    let suite = FakeSuite::default();
    let _ = wrap(&suite);
    let encrypted: Vec<_> = suite
        .take_calls()
        .into_iter()
        .filter_map(|call| match call {
            Call::Encrypt { key, payload } => Some((key, payload)),
            _ => None,
        })
        .collect();
    assert_eq!(encrypted.len(), 4);
    assert!(encrypted[0].1 == [&[0; 16][..], request().as_bytes()].concat());
    for (position, (key, _)) in HopPosition::ALL.into_iter().rev().zip(&encrypted) {
        assert!(*key == by_the_book(&wire_at(position), position).payload);
    }
}

/// Section 6.7: decapsulation, derivation, MAC; then the replay check, which
/// happens outside; the payload only after it.
#[test]
fn the_payload_is_not_touched_before_the_replay_check() {
    for position in HopPosition::ALL {
        let wire = wire_at(position);
        let suite = FakeSuite::default();
        let opener = opener(&suite, position);
        let (_, instructions) = open(&opener, &wire).unwrap();

        let calls = suite.take_calls();
        let at = |wanted: fn(&Call) -> bool| {
            let found: Vec<_> = (0..calls.len()).filter(|i| wanted(&calls[*i])).collect();
            assert_eq!(found.len(), 1);
            found[0]
        };
        let decapsulated = at(|call| matches!(call, Call::Decapsulate { .. }));
        let extracted = at(|call| matches!(call, Call::Extract { .. }));
        let opened = at(|call| matches!(call, Call::Open { .. }));
        assert!(decapsulated < extracted && extracted < opened);
        assert!(!calls.iter().any(|call| matches!(call, Call::Decrypt { .. })));

        let frame = Frame::parse(&wire[..]).unwrap();
        assert!(opener.open_payload(instructions, &frame).is_ok());
        let key = by_the_book(&wire, position).payload.to_vec();
        assert_eq!(suite.take_calls(), [Call::Decrypt { key }]);
    }
}

#[test]
fn a_mix_yields_the_next_layers_and_the_edge_a_request() {
    for (position, left) in HopPosition::ALL.into_iter().zip([3, 2, 1, 0]) {
        let wire = wire_at(position);
        let opener = opener(&FakeSuite::default(), position);
        let (_, instructions) = open(&opener, &wire).unwrap();
        let action = opener.open_payload(instructions, &Frame::parse(&wire[..]).unwrap());
        match action.unwrap() {
            Action::Forward(relay) => {
                assert_eq!(Some(relay.hops_left), position.hops_left());
                let next = wire_at(HopPosition::ALL[usize::from(position.index())]);
                let end = left * HEADER_LAYER_LEN;
                assert!(relay.header[..end] == next[HEADER_AT..HEADER_AT + end]);
                assert!(relay.payload[..] == next[PAYLOAD_AT..]);
            }
            Action::Deliver(plaintext) => {
                assert_eq!(position, HopPosition::Edge);
                assert!(plaintext.as_bytes() == request().as_bytes());
            }
            Action::DeliverToClient { .. } => panic!("{position:?} took a request for a reply"),
        }
    }
}

/// SW-035. The opener passes on nothing of the filler it received: the ingress
/// writes a new one over zeros, never over the marks of the previous hop.
#[test]
fn a_relay_holds_only_zeros_after_the_next_layers() {
    for (position, left) in HopPosition::ALL.into_iter().zip([3, 2, 1]) {
        let mut wire = wire_at(position);
        let filler_at = HEADER_AT + (left + 1) * HEADER_LAYER_LEN;
        wire[filler_at..PAYLOAD_AT].fill(0xa5);
        let opener = opener(&FakeSuite::default(), position);
        let (_, instructions) = open(&opener, &wire).unwrap();
        let action = opener.open_payload(instructions, &Frame::parse(&wire[..]).unwrap());
        let Ok(Action::Forward(relay)) = action else {
            panic!("{position:?} did not forward");
        };
        let (layers, rest) = relay.header.split_at(left * HEADER_LAYER_LEN);
        assert!(layers.iter().any(|byte| *byte != 0));
        assert!(rest.iter().all(|byte| *byte == 0));
    }
}

#[test]
fn an_epoch_takes_a_single_key() {
    let first = private_key(HopPosition::First);
    let alive = Rc::downgrade(&first.alive);
    let mut opener =
        LayerOpener::new(FakeSuite::default(), id(HopPosition::First), HopPosition::First);
    assert_eq!(opener.install_key(NOW, first), Ok(()));
    let other = || FakePrivateKey { bytes: [0xee; 32], alive: Rc::new(()) };
    assert_eq!(opener.install_key(NOW, other()), Err(KeyRefused::AlreadyInstalled));
    assert_eq!(opener.install_key(Epoch::new(1_001), other()), Ok(()));
    // The first key is still the one in use.
    assert!(alive.upgrade().is_some());
    assert!(open(&opener, &wire_at(HopPosition::First)).is_ok());
}

/// SW-022. Dropped at once, not at the next frame. The oldest open epoch stays.
#[test]
fn forgetting_an_epoch_drops_its_key_and_no_other() {
    let mut opener =
        LayerOpener::new(FakeSuite::default(), id(HopPosition::First), HopPosition::First);
    let alive: Vec<Weak<()>> = [998, 999, 1_000, 1_001]
        .into_iter()
        .map(|epoch| {
            let key = private_key(HopPosition::First);
            let alive = Rc::downgrade(&key.alive);
            opener.install_key(Epoch::new(epoch), key).unwrap();
            alive
        })
        .collect();
    let living = || alive.iter().map(|key| key.upgrade().is_some()).collect::<Vec<_>>();
    assert_eq!(living(), [true; 4]);
    opener.forget_before(NOW);
    assert_eq!(living(), [false, false, true, true]);
    assert!(open(&opener, &wire_at(HopPosition::First)).is_ok());
    opener.forget_before(Epoch::new(1_001));
    assert_eq!(living(), [false, false, false, true]);
}

#[test]
fn debug_output_never_shows_nodes_keys_or_route() {
    let suite = FakeSuite::default();
    let outgoing = wrap(&suite);
    assert_eq!(format!("{outgoing:?}"), "OutgoingFrame(<redacted>)");
    let opener = opener(&suite, HopPosition::First);
    assert_eq!(format!("{opener:?}"), "LayerOpener(<redacted>)");
    let (_, instructions) = open(&opener, &outgoing.wire).unwrap();
    assert_eq!(format!("{instructions:?}"), "LayerInstructions(<redacted>)");
}

mod adversary {
    use super::*;

    /// SW-022. The node saw no frame for three epochs. The late key wakes it up:
    /// that key is dropped, and so is the one that expired meanwhile.
    #[test]
    fn a_late_key_is_dropped_together_with_the_expired_one() {
        let first = HopPosition::First;
        let expired = private_key(first);
        let late = private_key(first);
        let alive = [&expired, &late].map(|key| Rc::downgrade(&key.alive));
        let mut opener = LayerOpener::new(FakeSuite::default(), id(first), first);
        opener.install_key(NOW, expired).unwrap();
        let guard = InMemoryReplayGuard::new(64.try_into().unwrap());
        let mut node =
            NodeIngress::new(id(first), opener, guard, NoLog, EpochWindow::starting_at(now()));
        assert!(alive[0].upgrade().is_some());

        let three_epochs_later =
            UnixTime::from_seconds(u64::from(NOW.get() + 3) * EPOCH_SECONDS + EPOCH_SECONDS / 2);
        let outcome = node.install_key(three_epochs_later, Epoch::new(1_001), late);
        assert_eq!(outcome, Err(KeyRefused::EpochForgotten));
        assert!(alive.iter().all(|key| key.upgrade().is_none()));
    }

    fn header_refused(opener: &LayerOpener<FakeSuite>, wire: &Wire) -> bool {
        opener.open_header(&Frame::parse(&wire[..]).unwrap()).is_err()
    }

    /// Traps D01 and D10. A forged MAC is the last thing the node looks at.
    #[test]
    fn a_forged_mac_stops_the_node_before_anything_else() {
        for position in HopPosition::ALL {
            let genuine = wire_at(position);
            let suite = FakeSuite::default();
            let mut node = node(&suite, position);
            let mut forged = genuine.clone();
            let layers_end = HEADER_AT + HEADER_LAYER_LEN * (5 - usize::from(position.index()));
            forged[layers_end - 1] ^= 1;
            let discarded = node.accept(now(), &forged[..], &mut FakeRng::default()).unwrap_err();
            assert_eq!(discarded.reason(), FORGED);
            assert!(matches!(suite.take_calls().last(), Some(Call::Open { .. })));
            assert_eq!(node.replay_guard().remembered(), 0);
            assert!(node.accept(now(), &genuine[..], &mut FakeRng::default()).is_ok());
        }
    }

    /// An authentic layer, sealed by hand by whoever built the frame, whose
    /// instructions the node must not follow. Refusing it later would leave its
    /// tag in the guard.
    #[test]
    fn forbidden_instructions_are_refused_before_their_tag_is_registered() {
        for position in HopPosition::ALL {
            let genuine = wire_at(position);
            let honest = routing_of(position);
            let end = HEADER_AT + HEADER_LAYER_LEN * (4 - usize::from(position.index()));
            let with_routing = |routing: &[u8; ROUTING_LEN]| {
                // The next layers do not matter: nobody opens them here.
                let header =
                    by_the_book(&genuine, position).seal(routing, &genuine[HEADER_AT..end]);
                let mut wire = genuine.clone();
                wire[HEADER_AT..PAYLOAD_AT].copy_from_slice(&header[..]);
                wire
            };
            let suite = FakeSuite::default();
            let mut accepting = node(&suite, position);
            let control = with_routing(&honest);
            assert!(accepting.accept(now(), &control[..], &mut FakeRng::default()).is_ok());
            if position == HopPosition::Edge {
                // The same frame as a reply: the command alone decides.
                let mut accepting = node(&suite, position);
                let mut reply = honest;
                reply[0] = 3;
                let admitted =
                    accepting.accept(now(), &with_routing(&reply)[..], &mut FakeRng::default());
                assert!(matches!(admitted, Ok(Admitted::DeliverToClient { .. })));
            }

            let changed = |at: usize, bytes: &[u8]| {
                let mut routing = honest;
                routing[at..at + bytes.len()].copy_from_slice(bytes);
                routing
            };
            let mut forbidden = vec![
                changed(0, &[0]),
                changed(0, &[4]),
                changed(0, &[0xff]),
                changed(1, &[1]),
                changed(2, &[1]),
                changed(3, &[1]),
                changed(4, &600_001_u32.to_be_bytes()),
                changed(4, &[0xff; 4]),
            ];
            if position == HopPosition::Edge {
                forbidden.push(changed(0, &[1]));
                forbidden.push(routing_of(HopPosition::Third));
                forbidden.push(changed(4, &1_u32.to_be_bytes()));
                forbidden.push(changed(8, &[1]));
                forbidden.push(changed(ROUTING_LEN - 1, &[1]));
                for at in 1..8 {
                    let mut reply = changed(0, &[3]);
                    reply[at] = 1;
                    forbidden.push(reply);
                }
            } else {
                forbidden.push(changed(0, &[2]));
                forbidden.push(changed(0, &[3]));
                forbidden.push(routing_of(HopPosition::Edge));
            }
            let mut node = node(&suite, position);
            for routing in forbidden {
                let wire = with_routing(&routing);
                let _ = suite.take_calls();
                let discarded = node.accept(now(), &wire[..], &mut FakeRng::default()).unwrap_err();
                assert_eq!(discarded.reason(), FORGED);
                assert_eq!(node.replay_guard().remembered(), 0);
                // It is the instructions that were refused, not the MAC.
                assert!(suite.take_calls().iter().any(|call| matches!(call, Call::Open { .. })));
            }
        }
    }

    /// The node, its position and the epoch enter the derivation, so the same
    /// private key opens the frame only in the one place it was made for.
    #[test]
    fn a_layer_opens_only_for_its_node_position_and_epoch() {
        for position in HopPosition::ALL {
            let wire = wire_at(position);
            let suite = FakeSuite::default();
            assert!(open(&opener(&suite, position), &wire).is_ok());

            let mut other_node = LayerOpener::new(suite.clone(), NodeId::new([9; 32]), position);
            other_node.install_key(NOW, private_key(position)).unwrap();
            assert!(header_refused(&other_node, &wire));

            for other in HopPosition::ALL.into_iter().filter(|other| *other != position) {
                let mut moved = LayerOpener::new(suite.clone(), id(position), other);
                moved.install_key(NOW, private_key(position)).unwrap();
                assert!(header_refused(&moved, &wire));
            }

            let mut two_epochs = opener(&suite, position);
            two_epochs.install_key(Epoch::new(1_001), private_key(position)).unwrap();
            let mut postponed = wire;
            postponed[PREFIX_LEN - 1] += 1;
            assert!(header_refused(&two_epochs, &postponed));
        }
    }

    /// The whole prefix is authenticated, the kind included, although the ingress
    /// already lets only one kind through.
    #[test]
    fn a_frame_of_another_kind_does_not_authenticate() {
        let mut wire = wire_at(HopPosition::First);
        let opener = opener(&FakeSuite::default(), HopPosition::First);
        assert!(open(&opener, &wire).is_ok());
        for kind in [Kind::Pad, Kind::Directory, Kind::Deliver] {
            wire[1] = kind as u8;
            assert!(header_refused(&opener, &wire));
        }
    }

    #[test]
    fn an_epoch_without_a_key_costs_no_decapsulation() {
        let wire = wire_at(HopPosition::First);
        let suite = FakeSuite::default();
        let mut opener =
            LayerOpener::new(suite.clone(), id(HopPosition::First), HopPosition::First);
        opener.install_key(Epoch::new(999), private_key(HopPosition::First)).unwrap();
        assert!(header_refused(&opener, &wire));
        assert_eq!(suite.take_calls(), []);
        opener.install_key(NOW, private_key(HopPosition::First)).unwrap();
        assert!(open(&opener, &wire).is_ok());
    }

    /// SW-022. Keys do not come back with a stale command, nor with a clock that
    /// went back.
    #[test]
    fn a_forgotten_epoch_never_gets_a_key_again() {
        let wire = wire_at(HopPosition::First);
        let mut opener = opener(&FakeSuite::default(), HopPosition::First);
        assert!(open(&opener, &wire).is_ok());
        opener.forget_before(Epoch::new(1_001));
        opener.forget_before(Epoch::new(5));
        for epoch in [0, 5, 999, 1_000] {
            let key = private_key(HopPosition::First);
            let alive = Rc::downgrade(&key.alive);
            assert_eq!(opener.install_key(Epoch::new(epoch), key), Err(KeyRefused::EpochForgotten));
            assert!(alive.upgrade().is_none());
        }
        assert!(header_refused(&opener, &wire));
        let next = opener.install_key(Epoch::new(1_001), private_key(HopPosition::First));
        assert_eq!(next, Ok(()));
    }

    #[test]
    fn a_ciphertext_that_the_kem_refuses_stops_the_node_at_once() {
        let wire = wire_at(HopPosition::First);
        assert!(open(&opener(&FakeSuite::default(), HopPosition::First), &wire).is_ok());
        let suite = FakeSuite::lying(Lie::RefusesCiphertexts);
        assert!(header_refused(&opener(&suite, HopPosition::First), &wire));
        assert!(matches!(suite.take_calls()[..], [Call::Decapsulate { .. }]));
    }

    /// SW-034, trap D10. The KEM says yes, and it proves nothing.
    #[test]
    fn a_wrong_secret_is_caught_by_the_mac() {
        for position in HopPosition::ALL {
            let wire = wire_at(position);
            assert!(open(&opener(&FakeSuite::default(), position), &wire).is_ok());
            let suite = FakeSuite::lying(Lie::WrongSecret);
            assert!(header_refused(&opener(&suite, position), &wire));
            assert!(matches!(suite.take_calls().last(), Some(Call::Open { .. })));
        }
    }

    /// A cipher that verifies nothing lets noise through as routing. The strict
    /// format is a second barrier: noise is never carried out.
    #[test]
    fn noise_is_not_an_instruction_even_if_the_cipher_accepts_it() {
        let suite = FakeSuite::lying(Lie::AcceptsAnyMac);
        for position in HopPosition::ALL {
            let mut wire = wire_at(position);
            assert!(open(&opener(&suite, position), &wire).is_ok());
            wire[HEADER_AT] ^= 1;
            assert!(header_refused(&opener(&suite, position), &wire));
        }
    }

    /// SW-036. Every one of the 16 zeros counts, and only they do. A mix cannot
    /// check anything (trap D07).
    #[test]
    fn the_edge_refuses_a_payload_that_does_not_open_with_zeros() {
        let [mixes @ .., edge] = HopPosition::ALL;
        let (at_mix, at_edge) = (wire_at(mixes[0]), wire_at(edge));
        for dirty in 0..16 {
            let suite = FakeSuite::lying(Lie::DirtyPayload(dirty));
            let mut mix = node(&suite, mixes[0]);
            assert!(mix.accept(now(), &at_mix[..], &mut FakeRng::default()).is_ok());
            let mut mailbox = node(&suite, edge);
            let discarded = mailbox.accept(now(), &at_edge[..], &mut FakeRng::default());
            assert_eq!(discarded.unwrap_err().reason(), FORGED);
            // Section 6.7: by then the tag is in.
            assert_eq!(mailbox.replay_guard().remembered(), 1);
        }
        let suite = FakeSuite::lying(Lie::DirtyPayload(16));
        assert!(node(&suite, edge).accept(now(), &at_edge[..], &mut FakeRng::default()).is_ok());
    }

    fn sent_with(lie: Lie) -> (Result<OutgoingFrame, SuiteFailure>, Vec<Call>) {
        let suite = FakeSuite::lying(lie);
        let sent =
            FrameBuilder::new(suite.clone()).wrap(&route(), request(), &mut FakeRng::default());
        (sent, suite.take_calls())
    }

    /// Five keys for each of four layers. A key that was not derived would be one
    /// that everybody knows, so nothing is done after the failure.
    #[test]
    fn no_frame_leaves_if_a_key_was_not_derived() {
        for failing in 0..20 {
            let (sent, calls) = sent_with(Lie::FailsToExpand(failing));
            assert_eq!(sent.err(), Some(SuiteFailure), "expansion {failing}");
            assert!(matches!(calls.last(), Some(Call::Expand { .. })));
        }
        assert!(sent_with(Lie::FailsToExpand(20)).0.is_ok());
    }

    /// The missing layer may be the innermost: the request would reach the third
    /// mix in clear.
    #[test]
    fn no_frame_leaves_if_a_payload_layer_was_not_added() {
        for failing in 0..4 {
            let (sent, calls) = sent_with(Lie::FailsToEncrypt(failing));
            assert_eq!(sent.err(), Some(SuiteFailure), "layer {failing}");
            assert!(matches!(calls.last(), Some(Call::Encrypt { .. })));
        }
        assert!(sent_with(Lie::FailsToEncrypt(4)).0.is_ok());
    }

    /// Every key of the layer counts, also those that the MAC does not need. The
    /// outcome is the same as for a forgery, and the tag stays unused.
    #[test]
    fn a_node_that_cannot_derive_a_key_refuses_the_header() {
        for position in HopPosition::ALL {
            let wire = wire_at(position);
            for failing in 0..5 {
                let suite = FakeSuite::lying(Lie::FailsToExpand(failing));
                let mut node = node(&suite, position);
                let outcome = node.accept(now(), &wire[..], &mut FakeRng::default());
                let reason = outcome.err().map(|discarded| discarded.reason());
                assert_eq!(reason, Some(FORGED), "{position:?}, expansion {failing}");
                assert!(matches!(suite.take_calls().last(), Some(Call::Expand { .. })));
                assert_eq!(node.replay_guard().remembered(), 0);
            }
            let suite = FakeSuite::lying(Lie::FailsToExpand(5));
            assert!(open(&opener(&suite, position), &wire).is_ok());
        }
    }

    /// The double fails after doing its work, so that at the edge the zeros are
    /// there: only the reported failure can stop the frame.
    #[test]
    fn a_node_that_cannot_decrypt_the_payload_does_nothing_with_it() {
        for position in HopPosition::ALL {
            let wire = wire_at(position);
            let opener = opener(&FakeSuite::lying(Lie::FailsToDecrypt), position);
            let (_, instructions) = open(&opener, &wire).unwrap();
            let action = opener.open_payload(instructions, &Frame::parse(&wire[..]).unwrap());
            assert_eq!(action.err(), Some(AuthenticationFailed), "{position:?}");
        }
    }
}
