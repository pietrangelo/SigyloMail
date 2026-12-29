//! A request from client to mailbox, through four nodes with real cryptography,
//! and what an attacker on the way can do to it.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod support;

use sigylowire_core::{
    Admitted, EPOCH_SECONDS, Epoch, EpochKeys, FRAME_LEN, HEADER_LAYER_LEN, HopDelay, KeyRefused,
    Request, RequestParts, UnixTime,
};
use sigylowire_crypto::{NodePrivateKey, PostQuantumSuite};
use sigylowire_mix::{FrameBuilder, HopPosition};
use support::{
    ByHand, DELAYS, FORGED, HEADER_AT, NOW, PAYLOAD_AT, REPLAYED, filler_at, forwarded, id,
    journey, node, now, private_key, reason_of, request, rng, route, route_with, share_a_block,
    wrap,
};
use zeroize::Zeroizing;

#[test]
fn a_request_crosses_four_nodes_and_reaches_its_mailbox() {
    let mut rng = rng();
    let outgoing =
        FrameBuilder::new(PostQuantumSuite).wrap(NOW, &route(), &request(), &mut rng).unwrap();
    assert_eq!(outgoing.first_hop, id(HopPosition::First));
    let mut wire = outgoing.wire;
    let [mixes @ .., edge] = HopPosition::ALL;
    let nexts = [HopPosition::Second, HopPosition::Third, edge];
    for ((position, next), millis) in mixes.into_iter().zip(nexts).zip(DELAYS) {
        let admitted = node(position).accept(now(), &wire[..], &mut rng);
        let Ok(Admitted::Forward(forward)) = admitted else {
            panic!("{position:?}: {admitted:?}");
        };
        assert_eq!(forward.next, id(next));
        assert_eq!(Some(forward.delay), HopDelay::from_millis(millis));
        wire = forward.wire;
    }
    let admitted = node(edge).accept(now(), &wire[..], &mut rng);
    let Ok(Admitted::Deliver(delivery)) = admitted else {
        panic!("{admitted:?}");
    };
    assert_eq!(delivery.epoch(), NOW);
    let RequestParts { command, surb, body } = delivery.into_parts().unwrap();
    let received = Request::new(command.unwrap(), surb, body.as_bytes());
    assert!(received.as_bytes() == request().as_bytes());
}

/// The second composition, written from the specification, gives the same bytes.
/// The hostile frames below rest on it.
#[test]
fn the_builder_agrees_with_a_frame_composed_by_hand() {
    assert!(wrap(&mut rng()) == ByHand::honest(HopPosition::First).build(&mut rng()));
}

/// SW-033, trap M06. At every hop, not only when they leave: nothing but
/// prefix and destination links two sendings of the same request.
#[test]
fn two_sendings_of_a_request_share_nothing_but_prefix_and_destination() {
    let mut rng = rng();
    let [first, second] = [(); 2].map(|()| journey(&mut rng));
    for (a, b) in first.iter().zip(&second) {
        assert!(a[..HEADER_AT] == b[..HEADER_AT]);
        assert!(!share_a_block(&a[HEADER_AT..], &b[HEADER_AT..]));
    }
}

#[test]
fn what_enters_a_mix_and_what_leaves_it_share_only_the_prefix() {
    let wires = journey(&mut rng());
    for pair in wires.windows(2) {
        assert!(pair[0][..8] == pair[1][..8]);
        assert!(!share_a_block(&pair[0][8..], &pair[1][8..]));
    }
}

const NEXT: Epoch = Epoch::new(NOW.get() + 1);

/// Every epoch has its own key.
fn next_key(position: HopPosition) -> NodePrivateKey {
    NodePrivateKey::from_seed(&Zeroizing::new([0x60 + position.index(); 32]))
}

/// The start of the epoch after `NOW`, when both are open.
fn start_of_next() -> UnixTime {
    UnixTime::from_seconds(u64::from(NEXT.get()) * EPOCH_SECONDS)
}

/// A frame for the first mix, built for the epoch after `NOW`.
fn next_wire() -> Box<[u8; FRAME_LEN]> {
    let route = route_with(|position| next_key(position).public_key());
    FrameBuilder::new(PostQuantumSuite).wrap(NEXT, &route, &request(), &mut rng()).unwrap().wire
}

/// SW-022. The node is never rebuilt, so its replay tags survive the arrival of
/// the key.
#[test]
fn a_key_installed_while_running_opens_the_next_epoch() {
    let (current, next) = (wrap(&mut rng()), next_wire());
    let mut node = node(HopPosition::First);
    assert!(node.accept(now(), &current[..], &mut rng()).is_ok());
    let early = node.accept(start_of_next(), &next[..], &mut rng());
    assert_eq!(early.unwrap_err().reason(), FORGED);

    assert_eq!(node.install_key(start_of_next(), NEXT, next_key(HopPosition::First)), Ok(()));
    let admitted = node.accept(start_of_next(), &next[..], &mut rng());
    assert!(matches!(admitted, Ok(Admitted::Forward(_))));
    for seen in [&current, &next] {
        let replayed = node.accept(start_of_next(), &seen[..], &mut rng());
        assert_eq!(replayed.unwrap_err().reason(), REPLAYED);
    }
    let second = node.install_key(start_of_next(), NEXT, next_key(HopPosition::Second));
    assert_eq!(second, Err(KeyRefused::AlreadyInstalled));
}

mod adversary {
    use chacha20::ChaCha20Rng;
    use rand_core::SeedableRng;
    use sigylowire_core::{EpochWindow, InMemoryReplayGuard, NodeId, NodeIngress};
    use sigylowire_mix::{LayerOpener, ROUTING_LEN};

    use super::*;
    use crate::support::{NoLog, Node, Wire, honest_routing, ingress, routing};

    fn remembers_nothing(node: &Node) -> bool {
        node.replay_guard().remembered() == 0
    }

    /// SW-030, SW-034, SW-040, trap D01. Every byte of prefix, destination,
    /// ciphertext, sealed routing, nested layers and MAC, at every hop. The
    /// genuine frame still passes afterwards.
    #[test]
    fn a_change_in_any_authenticated_byte_is_refused_and_burns_nothing() {
        for (position, genuine) in HopPosition::ALL.into_iter().zip(journey(&mut rng())) {
            assert!(node(position).accept(now(), &genuine[..], &mut rng()).is_ok());
            let mut node = node(position);
            let mut wire = genuine.clone();
            for at in 0..filler_at(position) {
                let mask = 1 << (at % 8);
                wire[at] ^= mask;
                let reason = reason_of(&mut node, &wire);
                assert!(at < HEADER_AT || reason == FORGED, "byte {at}: {reason:?}");
                wire[at] ^= mask;
            }
            assert!(remembers_nothing(&node));
            assert!(node.accept(now(), &genuine[..], &mut rng()).is_ok());
        }
    }

    /// The same, for all eight bits of one byte in each region and its edges.
    #[test]
    fn no_bit_of_a_layer_is_ignored() {
        let genuine = wrap(&mut rng());
        assert!(node(HopPosition::First).accept(now(), &genuine[..], &mut rng()).is_ok());
        let mut node = node(HopPosition::First);
        let end = filler_at(HopPosition::First);
        let regions = [
            HEADER_AT,
            HEADER_AT + 1_087,
            HEADER_AT + 1_088,
            // The highest bit of the X25519 share, which X25519 itself ignores.
            HEADER_AT + 1_119,
            HEADER_AT + 1_120,
            HEADER_AT + 1_159,
            HEADER_AT + 1_160,
            HEADER_AT + 2_500,
            end - 33,
            end - 32,
            end - 1,
        ];
        for bit in regions.into_iter().flat_map(|at| at * 8..at * 8 + 8) {
            let mut wire = genuine.clone();
            wire[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(reason_of(&mut node, &wire), FORGED);
        }
        assert!(remembers_nothing(&node));
        assert!(node.accept(now(), &genuine[..], &mut rng()).is_ok());
    }

    /// SW-035, trap M13. A mark in the filler is not noticed and does not
    /// matter: the output is the same, byte by byte, as without it.
    #[test]
    fn a_mark_in_the_filler_passes_and_does_not_come_out() {
        for (position, genuine) in HopPosition::ALL.into_iter().zip(journey(&mut rng())) {
            let mut marked = genuine.clone();
            marked[filler_at(position)..PAYLOAD_AT].iter_mut().for_each(|byte| *byte ^= 0xa5);
            if position == HopPosition::Edge {
                assert!(node(position).accept(now(), &marked[..], &mut rng()).is_ok());
                continue;
            }
            // Not the generator that built the frame: its bytes are already in there.
            let filler = || ChaCha20Rng::from_seed([43; 32]);
            let mut later = filler();
            let clean = forwarded(position, &genuine, &mut filler());
            assert!(clean == forwarded(position, &marked, &mut later));
            // All of it is new: what the previous hop wrote and what this one freed.
            let new_filler = filler_at(position) - HEADER_LAYER_LEN..PAYLOAD_AT;
            let again = forwarded(position, &genuine, &mut later);
            for other in [&genuine, &marked, &again] {
                assert!(!share_a_block(&clean[new_filler.clone()], &other[..]));
            }
        }
    }

    /// SW-036, traps D07 and M09. A mix cannot see the mark; the edge refuses
    /// the frame and has no request, hence no slot, to look at.
    #[test]
    fn a_mark_in_the_payload_is_refused_by_the_edge() {
        let wires = journey(&mut rng());
        let edge = HopPosition::Edge;
        assert!(node(edge).accept(now(), &wires[3][..], &mut rng()).is_ok());
        for at in [0, 15, 16, 31, 32, 6_000, 11_560, 11_575] {
            for (marked_by, genuine) in wires.iter().enumerate() {
                let mut wire = genuine.clone();
                wire[PAYLOAD_AT + at] ^= 1;
                for position in &HopPosition::ALL[marked_by..3] {
                    wire = forwarded(*position, &wire, &mut rng());
                }
                assert_eq!(reason_of(&mut node(edge), &wire), FORGED);
            }
        }
    }

    /// SW-040. The copy is known by its layer, whatever else was changed.
    #[test]
    fn a_replay_is_refused_at_every_hop() {
        for (position, genuine) in HopPosition::ALL.into_iter().zip(journey(&mut rng())) {
            let mut node = node(position);
            assert!(node.accept(now(), &genuine[..], &mut rng()).is_ok());
            assert_eq!(reason_of(&mut node, &genuine), REPLAYED);
            let mut disguised = genuine.clone();
            disguised[filler_at(position)..].fill(0);
            assert_eq!(reason_of(&mut node, &disguised), REPLAYED);
            assert_eq!(node.replay_guard().remembered(), 1);
        }
    }

    /// SW-032. The other node even holds the same private key: its identifier is
    /// in the derivation.
    #[test]
    fn a_frame_moved_to_another_node_is_refused() {
        for (position, genuine) in HopPosition::ALL.into_iter().zip(journey(&mut rng())) {
            assert!(node(position).accept(now(), &genuine[..], &mut rng()).is_ok());
            let thief = NodeId::new([9; 32]);
            let mut opener = LayerOpener::new(PostQuantumSuite, thief, position);
            opener.install_key(NOW, private_key(position)).unwrap();
            let mut node = ingress(thief, opener, now());
            let mut moved = genuine;
            moved[8..HEADER_AT].copy_from_slice(thief.as_bytes());
            assert_eq!(reason_of(&mut node, &moved), FORGED);
            assert!(remembers_nothing(&node));
        }
    }

    /// Both epochs are open and have the same key, so that only the epoch in the
    /// prefix can make the difference.
    #[test]
    fn a_frame_moved_to_another_epoch_is_refused() {
        let start_of_now = UnixTime::from_seconds(3_600 * 1_000);
        for (position, genuine) in HopPosition::ALL.into_iter().zip(journey(&mut rng())) {
            assert!(node(position).accept(now(), &genuine[..], &mut rng()).is_ok());
            let mut opener = LayerOpener::new(PostQuantumSuite, id(position), position);
            for epoch in [Epoch::new(999), NOW] {
                opener.install_key(epoch, private_key(position)).unwrap();
            }
            let mut node = ingress(id(position), opener, start_of_now);
            let mut moved = genuine.clone();
            moved[4..8].copy_from_slice(&999_u32.to_be_bytes());
            let discarded = node.accept(start_of_now, &moved[..], &mut rng()).unwrap_err();
            assert_eq!(discarded.reason(), FORGED);
            assert!(remembers_nothing(&node));
            assert!(node.accept(start_of_now, &genuine[..], &mut rng()).is_ok());
        }
    }

    #[test]
    fn a_frame_opened_at_another_position_is_refused() {
        for (position, genuine) in HopPosition::ALL.into_iter().zip(journey(&mut rng())) {
            assert!(node(position).accept(now(), &genuine[..], &mut rng()).is_ok());
            for other in HopPosition::ALL.into_iter().filter(|other| *other != position) {
                let mut opener = LayerOpener::new(PostQuantumSuite, id(position), other);
                opener.install_key(NOW, private_key(position)).unwrap();
                let mut node = ingress(id(position), opener, now());
                assert_eq!(reason_of(&mut node, &genuine), FORGED);
                assert!(remembers_nothing(&node));
            }
        }
    }

    /// SW-044, SW-045. The sender is the attacker: every layer is authentic.
    #[test]
    fn an_authentic_header_with_forbidden_instructions_is_refused() {
        for position in HopPosition::ALL {
            let mut honest_node = node(position);
            let control = ByHand::honest(position).build(&mut rng());
            assert!(honest_node.accept(now(), &control[..], &mut rng()).is_ok());

            let next = honest_routing(position)[8..].try_into().unwrap();
            let mut forbidden: Vec<[u8; ROUTING_LEN]> =
                [0, 4, 0xff].map(|command| routing(command, 0, &next)).to_vec();
            for at in 1..4 {
                let mut reserved = honest_routing(position);
                reserved[at] = 1;
                forbidden.push(reserved);
            }
            if position == HopPosition::Edge {
                forbidden.push(routing(1, 0, id(HopPosition::First).as_bytes()));
                forbidden.push(routing(2, 1, &[0; 32]));
                // A reply for a client, but with a delay or a reserved byte.
                forbidden.push(routing(3, 1, &[0x77; 32]));
                for at in 1..4 {
                    let mut reserved = routing(3, 0, &[0x77; 32]);
                    reserved[at] = 1;
                    forbidden.push(reserved);
                }
                for at in 8..ROUTING_LEN {
                    let mut with_next = honest_routing(position);
                    with_next[at] = 1;
                    forbidden.push(with_next);
                }
            } else {
                forbidden.push(routing(1, 600_001, &next));
                forbidden.push(routing(1, u32::MAX, &next));
                forbidden.push(routing(2, 0, &[0; 32]));
                forbidden.push(routing(2, 0, &next));
                forbidden.push(routing(3, 0, &next));
            }

            let mut node = node(position);
            for routing in forbidden {
                let hostile = ByHand { routing, ..ByHand::honest(position) };
                assert_eq!(reason_of(&mut node, &hostile.build(&mut rng())), FORGED);
            }
            assert!(remembers_nothing(&node));
        }
    }

    /// SW-044: a mix takes the longest delay, and exactly that.
    #[test]
    fn the_longest_delay_is_carried_out() {
        let position = HopPosition::Second;
        let slow = ByHand {
            routing: routing(1, 600_000, id(HopPosition::Third).as_bytes()),
            ..ByHand::honest(position)
        };
        match node(position).accept(now(), &slow.build(&mut rng())[..], &mut rng()) {
            Ok(Admitted::Forward(forward)) => {
                assert_eq!(Some(forward.delay), HopDelay::from_millis(600_000));
            }
            other => panic!("{other:?}"),
        }
    }

    /// SW-046. The attacker knows the secret that a careless node would compute,
    /// so the MAC of the hostile frame is right: only the KEM can refuse it.
    #[test]
    fn a_header_built_on_a_share_that_contributes_nothing_is_refused() {
        for position in HopPosition::ALL {
            // The same construction with a share that does contribute: the point 9,
            // of which the attacker has the secret too.
            let mut nine = [0; 32];
            nine[0] = 9;
            let control = ByHand { x25519_share: Some(nine), ..ByHand::honest(position) };
            let control = control.build(&mut rng());
            assert!(node(position).accept(now(), &control[..], &mut rng()).is_ok());

            let mut node = node(position);
            let mut one = [0; 32];
            one[0] = 1;
            for share in [[0; 32], one] {
                let hostile: Wire =
                    ByHand { x25519_share: Some(share), ..ByHand::honest(position) }
                        .build(&mut rng());
                assert_eq!(reason_of(&mut node, &hostile), FORGED);
            }
            assert!(remembers_nothing(&node));
        }
    }

    /// SW-022, SW-042. Neither by the passing of time nor after a restart that
    /// lost the tags does the key of a closed epoch come back.
    #[test]
    fn a_key_for_a_closed_epoch_is_refused_through_the_node() {
        let first = HopPosition::First;
        let resumed = || {
            let opener = LayerOpener::new(PostQuantumSuite, id(first), first);
            let guard = InMemoryReplayGuard::new(64.try_into().unwrap());
            let window = EpochWindow::resuming_after(NOW, now());
            NodeIngress::new(id(first), opener, guard, NoLog, window)
        };
        let mut aged = node(first);
        aged.advance_to(UnixTime::from_seconds(u64::from(NEXT.get()) * EPOCH_SECONDS + 900));
        for mut node in [aged, resumed()] {
            for closed in [Epoch::new(0), Epoch::new(999), NOW] {
                let refused = node.install_key(now(), closed, private_key(first));
                assert_eq!(refused, Err(KeyRefused::EpochForgotten));
            }
            assert_eq!(node.install_key(now(), NEXT, next_key(first)), Ok(()));
            assert!(node.accept(start_of_next(), &next_wire()[..], &mut rng()).is_ok());
        }
    }
}
