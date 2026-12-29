//! A request and its response, there and back through eight nodes with real
//! cryptography, and what mailbox, mixes and gateway can do to the reply.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod support;

use chacha20::ChaCha20Rng;
use rand_core::{CryptoRng, SeedableRng};
use sigylowire_core::{
    Admitted, Command, DiscardReason, EPOCH_SECONDS, Epoch, EpochKeys, Frame, HEADER_LAYER_LEN,
    HopDelay, NodeId, REQUEST_BODY_LEN, RESPONSE_BODY_LEN, Request, RequestParts, Response,
    SURB_LEN, SessionId, Status, Surb, SurbId, UnixTime,
};
use sigylowire_crypto::{NodePrivateKey, NodePublicKey, PostQuantumSuite};
use sigylowire_mix::{
    EdgeHop, FrameBuilder, HopPosition, LayerOpener, MixHop, PendingReplies, PendingReply, Route,
};
use support::{
    FORGED, HEADER_AT, NOW, Node, PAYLOAD_AT, REPLAYED, Wire, filler_at, id, ingress, node, now,
    private_key, reason_of, rng, route, share_a_block,
};
use zeroize::Zeroizing;

const SESSION: SessionId = SessionId::new([0x5e; 16]);
const DELAYS_BACK: [u32; 3] = [20, 3_000, 200_000];
/// First second of `NOW`, and the first one after it.
const START: u64 = 1_000 * EPOCH_SECONDS;
const END: u64 = START + EPOCH_SECONDS;

/// The nodes of the way back are not those of the way in.
fn back_id(position: HopPosition) -> NodeId {
    NodeId::new([0x50 + position.index(); 32])
}

fn back_key(position: HopPosition) -> NodePrivateKey {
    NodePrivateKey::from_seed(&Zeroizing::new([0x70 + position.index(); 32]))
}

fn way_back() -> Route<NodePublicKey> {
    let [first, second, third, gateway] = HopPosition::ALL;
    let mix = |position, millis| MixHop {
        id: back_id(position),
        key: back_key(position).public_key(),
        delay: HopDelay::from_millis(millis).unwrap(),
    };
    Route::new(
        [mix(first, DELAYS_BACK[0]), mix(second, DELAYS_BACK[1]), mix(third, DELAYS_BACK[2])],
        EdgeHop { id: back_id(gateway), key: back_key(gateway).public_key() },
    )
    .unwrap()
}

/// A node of either way whose clock says `seconds`.
fn node_at(id: NodeId, key: NodePrivateKey, position: HopPosition, seconds: u64) -> Node {
    node_in(NOW, id, key, position, seconds)
}

/// The same, with its key for `epoch`.
fn node_in(
    epoch: Epoch,
    id: NodeId,
    key: NodePrivateKey,
    position: HopPosition,
    seconds: u64,
) -> Node {
    let mut opener = LayerOpener::new(PostQuantumSuite, id, position);
    opener.install_key(epoch, key).unwrap();
    ingress(id, opener, UnixTime::from_seconds(seconds))
}

fn back_node(position: HopPosition) -> Node {
    node_at(back_id(position), back_key(position), position, START + EPOCH_SECONDS / 2)
}

fn builder() -> FrameBuilder<PostQuantumSuite> {
    FrameBuilder::new(PostQuantumSuite)
}

/// Always the same for the same generator.
fn prepared(rng: &mut impl CryptoRng) -> (Surb, PendingReply) {
    builder().surb(NOW, &way_back(), SESSION, rng).unwrap()
}

fn response() -> Response {
    Response::new(Command::Fetch, Status::Ok, &[0x66; RESPONSE_BODY_LEN])
}

fn respond(surb: Surb) -> Wire {
    builder().respond(surb, &response()).unwrap().wire
}

fn forwarded(position: HopPosition, wire: &Wire, rng: &mut impl CryptoRng) -> Wire {
    match back_node(position).accept(now(), &wire[..], rng) {
        Ok(Admitted::Forward(forward)) => forward.wire,
        other => panic!("{position:?} did not forward: {other:?}"),
    }
}

/// The genuine reply as each of the four nodes of the way back receives it. `rng`
/// writes the filler, new at every node.
fn arrivals(surb: Surb, rng: &mut impl CryptoRng) -> [Wire; 4] {
    arrivals_of(respond(surb), rng)
}

/// The same for a reply that has just left the mailbox.
fn arrivals_of(first: Wire, rng: &mut impl CryptoRng) -> [Wire; 4] {
    let second = forwarded(HopPosition::First, &first, rng);
    let third = forwarded(HopPosition::Second, &second, rng);
    let gateway = forwarded(HopPosition::Third, &third, rng);
    [first, second, third, gateway]
}

/// `request` as each of the four nodes of the way in receives it, and what the
/// mailbox takes out of it.
fn sent(request: Request, rng: &mut impl CryptoRng) -> ([Wire; 4], RequestParts) {
    let [first, second, third, edge] = HopPosition::ALL;
    let at_first = builder().wrap(&route(), request, rng).unwrap().wire;
    let at_second = support::forwarded(first, &at_first, rng);
    let at_third = support::forwarded(second, &at_second, rng);
    let at_edge = support::forwarded(third, &at_third, rng);
    match node(edge).accept(now(), &at_edge[..], rng) {
        Ok(Admitted::Deliver(delivery)) => {
            ([at_first, at_second, at_third, at_edge], delivery.into_parts().unwrap())
        }
        other => panic!("not delivered to the mailbox: {other:?}"),
    }
}

/// What the gateway sends to the client for the reply `wire`.
fn passed_on(wire: &Wire) -> Wire {
    // Not the generator of the frames: its bytes are already in there.
    let mut filler = ChaCha20Rng::from_seed([43; 32]);
    match back_node(HopPosition::Edge).accept(now(), &wire[..], &mut filler) {
        Ok(Admitted::DeliverToClient { session, wire }) => {
            assert!(session == SESSION);
            wire
        }
        other => panic!("not delivered to the client: {other:?}"),
    }
}

/// The genuine reply as the client receives it.
fn delivered(surb: Surb) -> Wire {
    let [.., at_gateway] = arrivals(surb, &mut rng());
    passed_on(&at_gateway)
}

fn waiting(pending: impl IntoIterator<Item = PendingReply>) -> PendingReplies<PostQuantumSuite> {
    let mut replies = PendingReplies::new(PostQuantumSuite);
    for reply in pending {
        replies.expect(reply).unwrap();
    }
    replies
}

fn open(replies: &mut PendingReplies<PostQuantumSuite>, wire: &Wire) -> Option<(SurbId, Response)> {
    replies.open(now(), &Frame::parse(&wire[..]).unwrap())
}

/// Whether this is the genuine response, whole.
fn is_genuine(opened: Option<(SurbId, Response)>) -> bool {
    opened.is_some_and(|(_, received)| received.as_bytes() == response().as_bytes())
}

/// FETCH, its reply block inside, answered by the mailbox. The clocks of the eight
/// nodes say `clocks`, in the order in which the frames meet them.
fn round_trip(clocks: [u64; 8]) -> Result<(SurbId, Response), (usize, DiscardReason)> {
    round_trip_in(NOW, clocks)
}

/// The same with a reply block of `epoch`, which nobody tells the request's frame.
fn round_trip_in(
    epoch: Epoch,
    clocks: [u64; 8],
) -> Result<(SurbId, Response), (usize, DiscardReason)> {
    let mut rng = rng();
    let (surb, pending) = builder().surb(epoch, &way_back(), SESSION, &mut rng).unwrap();
    let expected = pending.surb_id();
    let mut replies = waiting([pending]);
    let mut slot = [0; REQUEST_BODY_LEN];
    slot[..32].fill(0xd5);
    let request = Request::new(Command::Fetch, surb, &slot);
    let mut wire = builder().wrap(&route(), request, &mut rng).unwrap().wire;

    let way_in = HopPosition::ALL.map(|position| (id(position), private_key(position), position));
    let way_out =
        HopPosition::ALL.map(|position| (back_id(position), back_key(position), position));
    let nodes = way_in.into_iter().chain(way_out).zip(clocks).enumerate();
    for (hop, ((id, key, position), seconds)) in nodes {
        let mut node = node_in(epoch, id, key, position, seconds);
        let admitted = node.accept(UnixTime::from_seconds(seconds), &wire[..], &mut rng);
        wire = match admitted.map_err(|discarded| (hop, discarded.reason()))? {
            Admitted::Forward(forward) => forward.wire,
            Admitted::Deliver(delivery) => {
                assert_eq!((hop, delivery.epoch()), (3, epoch));
                let RequestParts { command, surb, body } = delivery.into_parts().unwrap();
                assert_eq!(command, Ok(Command::Fetch));
                assert!(*body.as_bytes() == slot);
                // SW-047, the part that needs the epoch document.
                assert_eq!(surb.first_hop, back_id(HopPosition::First));
                let sent = builder().respond(surb, &response()).unwrap();
                assert_eq!(sent.first_hop, back_id(HopPosition::First));
                sent.wire
            }
            Admitted::DeliverToClient { session, wire } => {
                assert_eq!(hop, 7);
                assert!(session == SESSION);
                wire
            }
        };
    }
    assert_eq!(wire[..4], [1, 4, 1, 0]);
    assert_eq!(wire[4..8], epoch.get().to_be_bytes());
    assert_eq!(wire[8..24], *expected.as_bytes());
    assert_eq!(wire[24..40], [0; 16]);
    let received_at = UnixTime::from_seconds(clocks[7]);
    let opened = replies.open(received_at, &Frame::parse(&wire[..]).unwrap()).unwrap();
    assert!(opened.0 == expected);
    Ok(opened)
}

#[test]
fn a_request_crosses_the_network_and_its_response_comes_back() {
    let (_, received) = round_trip([START + 1_800; 8]).unwrap();
    assert_eq!((received.command(), received.status()), (Some(Command::Fetch), Status::Ok));
    assert!(received.as_bytes() == response().as_bytes());
}

/// Section 5.1. The two rows of the table: the last send with `NOW` by a slow
/// client through fast nodes, and the first one by a fast client through slow
/// nodes. By the clock of the mailbox the first response is sent in the next epoch.
#[test]
fn the_two_worst_round_trips_of_the_specification_succeed() {
    // The client sees END - 601; it is END - 481, and the nodes see 120 s more.
    let last = END - 481 + 120;
    let slow = [0, 180, 360, 540, 660, 840, 1_020, 1_200].map(|elapsed| last + elapsed);
    assert!(slow[3] > END && slow[7] == END + 839);
    assert!(is_genuine(round_trip(slow).ok()));

    // The client sees START - 600; it is START - 720, and the nodes see 120 s less.
    assert!(is_genuine(round_trip([START - 840; 8]).ok()));
}

/// SW-021, SW-047. The request's frame takes the epoch of the reply block, with the
/// keys of that epoch, and the mailbox answers.
#[test]
fn a_request_and_its_response_travel_in_the_epoch_of_the_reply_block() {
    for epoch in [1, 999, 1_001, 0x0102_0304, u32::MAX].map(Epoch::new) {
        let middle = u64::from(epoch.get()) * EPOCH_SECONDS + 1_800;
        assert!(is_genuine(round_trip_in(epoch, [middle; 8]).ok()), "{epoch:?}");
    }
}

/// SW-047, and the half of SW-021 that gives a reply block and its request one
/// epoch. The reply block is prepared in the last second in which clients write
/// `NOW`, and the request leaves in the next. A frame of the next epoch around it
/// would be dropped in silence by the mailbox. Sending this late still breaks the
/// other half of SW-021: at that second a client must write the next epoch.
#[test]
fn a_request_that_leaves_after_the_switch_keeps_the_epoch_of_its_reply_block() {
    let [prepared_at, sent_at] = [END - 601, END - 600];
    let epoch_at = |seconds| Epoch::for_sending(UnixTime::from_seconds(seconds));
    assert_eq!([prepared_at, sent_at].map(epoch_at), [NOW, Epoch::new(1_001)]);
    // The clocks of the nodes are in `NOW`, then where both epochs are open.
    for seconds in [sent_at, END + 60] {
        let received = round_trip_in(epoch_at(prepared_at), [seconds; 8]);
        assert!(is_genuine(received.ok()), "{seconds}");
    }
}

/// SW-020. A reply is judged like every other frame, at each node of the way
/// back, and nobody corrects its epoch.
#[test]
fn a_reply_is_accepted_up_to_the_last_second_of_its_window_at_every_hop() {
    let middle = START + 1_800;
    for hop in 4..8 {
        let at = |seconds| {
            let mut clocks = [middle; 8];
            clocks[hop] = seconds;
            round_trip(clocks)
        };
        for seconds in [START - 900, END + 899] {
            assert!(is_genuine(at(seconds).ok()), "hop {hop} at {seconds}");
        }
        for seconds in [START - 901, END + 900] {
            assert_eq!(at(seconds).err(), Some((hop, DiscardReason::OutsideWindow)));
        }
    }
}

/// SW-038, SW-081. Delivered in the last second of the window, then behind a full
/// queue: 199 frames before it, one every 52 s.
#[test]
fn a_reply_that_waited_for_the_whole_queue_still_opens() {
    let (surb, pending) = prepared(&mut rng());
    let wire = delivered(surb);
    let frame = Frame::parse(&wire[..]).unwrap();
    let expiry = END + 900 + 10_800;
    let queued = END + 899 + 200 * 52;
    assert!(queued < expiry);
    let opened = waiting([pending]).open(UnixTime::from_seconds(queued), &frame);
    assert!(is_genuine(opened));
    for (seconds, opens) in [(expiry - 1, true), (expiry, false)] {
        let mut replies = waiting([prepared(&mut rng()).1]);
        let opened = replies.open(UnixTime::from_seconds(seconds), &frame);
        assert_eq!(is_genuine(opened), opens);
    }
}

/// From mailbox to client, nothing but prefix and destination has the same
/// 16 bytes on both sides of a node.
#[test]
fn what_enters_a_node_and_what_leaves_it_share_only_the_prefix() {
    let mut rng = rng();
    let (surb, _) = prepared(&mut rng);
    let arrivals = arrivals(surb, &mut rng);
    let last = passed_on(&arrivals[3]);
    for pair in arrivals.windows(2) {
        assert!(pair[0][..8] == pair[1][..8]);
        assert!(!share_a_block(&pair[0][8..], &pair[1][8..]));
    }
    assert!(!share_a_block(&arrivals[3][8..], &last[8..]));
}

/// SW-033. The same response to two requests, at every point of the way.
#[test]
fn two_replies_with_the_same_response_share_nothing_but_prefix_and_destination() {
    let mut rng = rng();
    let [first, second] = [(); 2].map(|()| {
        let (surb, _) = prepared(&mut rng);
        arrivals(surb, &mut rng)
    });
    for (a, b) in first.iter().zip(&second) {
        assert!(a[..HEADER_AT] == b[..HEADER_AT]);
        assert!(!share_a_block(&a[HEADER_AT..], &b[HEADER_AT..]));
    }
    let [a, b] = [&first[3], &second[3]].map(passed_on);
    assert!(a[8..24] != b[8..24]);
    assert!(!share_a_block(&a[PAYLOAD_AT..], &b[PAYLOAD_AT..]));
}

/// SW-033, SW-038, SW-088, trap M06. A retry: same command, same body, another
/// reply block. At every hop of both ways nothing but prefix and destination
/// links the two, and no node takes the second for a copy of the first.
#[test]
fn a_request_sent_again_with_its_own_surb_shares_nothing_with_the_first() {
    let mut rng = rng();
    let mut pending = Vec::new();
    let [first, second] = [(); 2].map(|()| {
        let (surb, keys) = prepared(&mut rng);
        pending.push(keys);
        let request = Request::new(Command::Deposit, surb, &[0x44; REQUEST_BODY_LEN]);
        let (way_in, parts) = sent(request, &mut rng);
        assert_eq!(parts.command, Ok(Command::Deposit));
        assert!(*parts.body.as_bytes() == [0x44; REQUEST_BODY_LEN]);
        (way_in, arrivals(parts.surb, &mut rng))
    });
    let hops_in = first.0.iter().zip(&second.0);
    for (a, b) in hops_in.chain(first.1.iter().zip(&second.1)) {
        assert!(a[..HEADER_AT] == b[..HEADER_AT]);
        assert!(!share_a_block(&a[HEADER_AT..], &b[HEADER_AT..]));
    }

    let mut entry = node(HopPosition::First);
    let mut mix = back_node(HopPosition::First);
    let mut replies = waiting(pending);
    for (way_in, way_out) in [&first, &second] {
        assert!(entry.accept(now(), &way_in[0][..], &mut rng).is_ok());
        assert!(mix.accept(now(), &way_out[0][..], &mut rng).is_ok());
        // SW-088: the first response is still good after the retry.
        assert!(is_genuine(open(&mut replies, &passed_on(&way_out[3]))));
    }
}

mod adversary {
    use sigylowire_core::{MalformedRequest, Plaintext};

    use super::*;
    use crate::support::{ByHand, routing};

    /// Bytes 36 to 4,804 of a reply block: its header.
    const SURB_HEADER_AT: usize = 36;
    const SURB_KEY_AT: usize = 4_804;

    fn surb_bytes(rng: &mut impl CryptoRng) -> [u8; SURB_LEN] {
        *prepared(rng).0.to_bytes().as_bytes()
    }

    /// Bytes 8 to 40 of the routing of a gateway.
    fn session_and_surb(id: SurbId) -> [u8; 32] {
        [&SESSION.as_bytes()[..], id.as_bytes()].concat().try_into().unwrap()
    }

    /// SW-040. The copy is known by its layer, whatever else was changed.
    #[test]
    fn a_replayed_reply_is_refused_at_every_hop() {
        let (surb, _) = prepared(&mut rng());
        for (position, genuine) in HopPosition::ALL.into_iter().zip(arrivals(surb, &mut rng())) {
            let mut node = back_node(position);
            assert!(node.accept(now(), &genuine[..], &mut rng()).is_ok());
            assert_eq!(reason_of(&mut node, &genuine), REPLAYED);
            let mut disguised = genuine;
            disguised[filler_at(position)..].fill(0);
            assert_eq!(reason_of(&mut node, &disguised), REPLAYED);
            assert_eq!(node.replay_guard().remembered(), 1);
        }
    }

    /// SW-038. The type stops an honest mailbox; one that kept the bytes is
    /// stopped by the first mix, even with another response.
    #[test]
    fn a_mailbox_that_answers_twice_is_heard_once() {
        let bytes = surb_bytes(&mut rng());
        let mut mix = back_node(HopPosition::First);
        let first = respond(Surb::from_bytes(&bytes));
        assert!(mix.accept(now(), &first[..], &mut rng()).is_ok());
        let other = Response::new(Command::Fetch, Status::Miss, &[0; RESPONSE_BODY_LEN]);
        let again = builder().respond(Surb::from_bytes(&bytes), &other).unwrap().wire;
        assert!(again != first);
        assert_eq!(reason_of(&mut mix, &again), REPLAYED);
    }

    /// What the types cannot stop: a client that copies the bytes of a request. The
    /// two replies have one header, and the first mix takes the second for a replay.
    #[test]
    fn a_request_copied_through_its_bytes_gets_one_reply_and_links_the_two() {
        let mut rng = rng();
        let request = Request::new(Command::Fetch, prepared(&mut rng).0, &[0; REQUEST_BODY_LEN]);
        let [first, second] = [(); 2].map(|()| {
            let mut copy = Plaintext::zeroed();
            copy.as_mut_bytes().copy_from_slice(request.as_bytes());
            respond(sent(Request::from_plaintext(copy), &mut rng).1.surb)
        });
        assert!(first[HEADER_AT..PAYLOAD_AT] == second[HEADER_AT..PAYLOAD_AT]);
        let mut mix = back_node(HopPosition::First);
        assert!(mix.accept(now(), &first[..], &mut rng).is_ok());
        assert_eq!(reason_of(&mut mix, &second), REPLAYED);
    }

    /// SW-037, SW-038. The refusal takes the same way as any reply. To the client it
    /// is a lost response: it learns nothing, and the keys are gone, so that not even
    /// a genuine response under the same reply block opens after it. Every other
    /// malformed request is in the tests of `sigylowire-core` and `sigylowire-mix`.
    #[test]
    fn malformed_request_is_refused_with_op_zero() {
        for (at, value) in [(0, 0), (0, 5), (0, 0x82), (1, 1), (2, 0x10), (3, 0x80)] {
            let mut rng = rng();
            let (surb, pending) = prepared(&mut rng);
            let genuine = delivered(Surb::from_bytes(surb.to_bytes().as_bytes()));
            let mut cell = Plaintext::zeroed();
            let honest = Request::new(Command::Fetch, surb, &[0x44; REQUEST_BODY_LEN]);
            cell.as_mut_bytes().copy_from_slice(honest.as_bytes());
            cell.as_mut_bytes()[at] = value;

            let (_, parts) = sent(Request::from_plaintext(cell), &mut rng);
            assert_eq!(parts.command, Err(MalformedRequest));
            let refusal = Response::refusal_of_malformed_request();
            let left = builder().respond(parts.surb, &refusal).unwrap();
            assert_eq!(left.first_hop, back_id(HopPosition::First));
            let [.., at_gateway] = arrivals_of(left.wire, &mut rng);
            let refused = passed_on(&at_gateway);
            assert!(refused[8..24] == *pending.surb_id().as_bytes());

            let mut replies = waiting([pending]);
            assert!(open(&mut replies, &refused).is_none(), "byte {at}: a response came out");
            assert!(open(&mut replies, &genuine).is_none(), "byte {at}: the keys are still there");
            assert!(is_genuine(open(&mut waiting([prepared(&mut support::rng()).1]), &genuine)));
            assert_eq!(refusal.as_bytes()[..4], [0x80, 2, 0, 0]);
            assert!(refusal.body() == [0; RESPONSE_BODY_LEN]);
        }
    }

    /// Section 6.3, L5. Marked by the mailbox's link or by any mix, the reply
    /// arrives. The gateway sees 16 bytes of noise with the mark and without it:
    /// it has nothing to compare. The client drops the reply and its keys.
    #[test]
    fn a_mark_in_the_payload_is_seen_only_by_the_client() {
        let (surb, pending) = prepared(&mut rng());
        let arrivals = arrivals(surb, &mut rng());
        let untouched = passed_on(&arrivals[3]);
        assert!(is_genuine(open(&mut waiting([pending]), &untouched)));
        assert!(untouched[PAYLOAD_AT..PAYLOAD_AT + 16] != [0; 16]);
        for at in [0, 15, 16, 31, 32, 6_000, 11_560, 11_575] {
            for (marked_by, genuine) in arrivals.iter().enumerate() {
                let mut wire = genuine.clone();
                wire[PAYLOAD_AT + at] ^= 1;
                for position in &HopPosition::ALL[marked_by..3] {
                    wire = forwarded(*position, &wire, &mut rng());
                }
                let marked = passed_on(&wire);
                assert!(marked[..HEADER_AT] == untouched[..HEADER_AT]);
                assert!(marked[PAYLOAD_AT..PAYLOAD_AT + 16] != [0; 16]);
                // A wide block: the mark is everywhere, so it points nowhere.
                assert!(!share_a_block(&marked[PAYLOAD_AT..], &untouched[PAYLOAD_AT..]));

                let mut replies = waiting([prepared(&mut rng()).1]);
                assert!(open(&mut replies, &marked).is_none(), "byte {at}, hop {marked_by}");
                assert!(open(&mut replies, &untouched).is_none());
            }
        }
    }

    /// The last link is protected by TLS, the gateway itself by nothing: every
    /// region of the block counts for the client too.
    #[test]
    fn a_payload_changed_by_the_gateway_does_not_open() {
        let genuine = delivered(prepared(&mut rng()).0);
        assert!(is_genuine(open(&mut waiting([prepared(&mut rng()).1]), &genuine)));
        for at in (0..11_576).step_by(1_157).chain([15, 16, 31, 32, 11_575]) {
            let mut wire = genuine.clone();
            wire[PAYLOAD_AT + at] ^= 0x80;
            let mut replies = waiting([prepared(&mut rng()).1]);
            assert!(open(&mut replies, &wire).is_none(), "byte {at}");
            assert!(open(&mut replies, &genuine).is_none(), "byte {at}");
        }
    }

    /// The node has the same key in both epochs, and both are open: only the
    /// epoch in the prefix can make the difference.
    #[test]
    fn a_surb_moved_to_another_epoch_by_the_mailbox_is_refused() {
        let first = HopPosition::First;
        let start = UnixTime::from_seconds(START);
        let mut opener = LayerOpener::new(PostQuantumSuite, back_id(first), first);
        for epoch in [Epoch::new(999), NOW] {
            opener.install_key(epoch, back_key(first)).unwrap();
        }
        let mut mix = ingress(back_id(first), opener, start);
        let genuine = surb_bytes(&mut rng());
        let mut moved = genuine;
        moved[..4].copy_from_slice(&999_u32.to_be_bytes());
        let sent = respond(Surb::from_bytes(&moved));
        assert_eq!(sent[4..8], 999_u32.to_be_bytes());
        let discarded = mix.accept(start, &sent[..], &mut rng()).unwrap_err();
        assert_eq!(discarded.reason(), FORGED);
        assert_eq!(mix.replay_guard().remembered(), 0);
        let sent = respond(Surb::from_bytes(&genuine));
        assert!(mix.accept(start, &sent[..], &mut rng()).is_ok());
    }

    /// The other node even holds the same private key: its identifier is in the
    /// derivation.
    #[test]
    fn a_surb_sent_to_another_first_hop_by_the_mailbox_is_refused() {
        let first = HopPosition::First;
        let thief = NodeId::new([9; 32]);
        let mut diverted = surb_bytes(&mut rng());
        let genuine = respond(Surb::from_bytes(&diverted));
        assert!(back_node(first).accept(now(), &genuine[..], &mut rng()).is_ok());

        diverted[4..36].copy_from_slice(thief.as_bytes());
        let sent = builder().respond(Surb::from_bytes(&diverted), &response()).unwrap();
        assert_eq!(sent.first_hop, thief);
        let mut mix = node_at(thief, back_key(first), first, START + 1_800);
        assert_eq!(reason_of(&mut mix, &sent.wire), FORGED);
        assert_eq!(mix.replay_guard().remembered(), 0);
    }

    /// The first mix authenticates all four layers, so nothing in the header is
    /// free for a mark. One bit in every 97 bytes and at the edges of each layer.
    #[test]
    fn a_header_changed_by_the_mailbox_is_refused() {
        let genuine = surb_bytes(&mut rng());
        let mut mix = back_node(HopPosition::First);
        let edges = (0..4).flat_map(|layer| {
            [0, 1_119, 1_120, 1_159, 1_160, 1_191].map(|at| layer * HEADER_LAYER_LEN + at)
        });
        for at in (0..SURB_KEY_AT - SURB_HEADER_AT).step_by(97).chain(edges) {
            let mut changed = genuine;
            changed[SURB_HEADER_AT + at] ^= 1;
            let sent = respond(Surb::from_bytes(&changed));
            assert_eq!(reason_of(&mut mix, &sent), FORGED, "byte {at}");
        }
        assert_eq!(mix.replay_guard().remembered(), 0);
        let sent = respond(Surb::from_bytes(&genuine));
        assert!(mix.accept(now(), &sent[..], &mut rng()).is_ok());
    }

    /// A mailbox that joins the parts of two reply blocks, both genuine. The frame
    /// travels, and the client that receives it finds noise.
    #[test]
    fn a_surb_made_of_two_does_not_open() {
        let mut rng = rng();
        let [(first, first_keys), (second, second_keys)] = [(); 2].map(|()| prepared(&mut rng));
        let [first, second] = [first, second].map(|surb| *surb.to_bytes().as_bytes());
        let mut mixed = first;
        mixed[SURB_KEY_AT..].copy_from_slice(&second[SURB_KEY_AT..]);
        let mut replies = waiting([first_keys, second_keys]);
        assert!(open(&mut replies, &delivered(Surb::from_bytes(&mixed))).is_none());
        // The keys named by the header are gone, those of the other are not.
        assert!(open(&mut replies, &delivered(Surb::from_bytes(&first))).is_none());
        assert!(is_genuine(open(&mut replies, &delivered(Surb::from_bytes(&second)))));
    }

    /// The gateways exchange the names of two replies on their way.
    #[test]
    fn a_response_never_opens_under_the_keys_of_another_request() {
        let mut rng = rng();
        let [(first, first_keys), (second, second_keys)] = [(); 2].map(|()| prepared(&mut rng));
        let mut wires = [first, second].map(delivered);
        let genuine = wires.clone();
        let ids = [first_keys.surb_id(), second_keys.surb_id()];
        wires[0][8..24].copy_from_slice(ids[1].as_bytes());
        wires[1][8..24].copy_from_slice(ids[0].as_bytes());
        let mut replies = waiting([first_keys, second_keys]);
        for wire in wires.iter().chain(&genuine) {
            assert!(open(&mut replies, wire).is_none());
        }
        let mut honest = support::rng();
        let mut replies = waiting([(); 2].map(|()| prepared(&mut honest).1));
        assert!(genuine.iter().all(|wire| is_genuine(open(&mut replies, wire))));
    }

    /// SW-038.
    #[test]
    fn a_delivery_with_an_unknown_or_used_identifier_opens_nothing() {
        let (surb, pending) = prepared(&mut rng());
        let genuine = delivered(surb);
        let mut replies = waiting([pending]);
        let mut unknown = genuine.clone();
        unknown[8] ^= 1;
        assert!(open(&mut replies, &unknown).is_none());
        assert!(is_genuine(open(&mut replies, &genuine)));
        assert!(open(&mut replies, &genuine).is_none());
        assert!(open(&mut PendingReplies::new(PostQuantumSuite), &genuine).is_none());
    }

    /// A sender who writes the command of a reply at the end of a request. The
    /// gateway cannot know, and passes the request on in clear; the client, even
    /// one that waits for that very identifier, does not take it for a response.
    #[test]
    fn a_request_sent_as_a_reply_gives_the_client_nothing() {
        let edge = HopPosition::Edge;
        let honest = ByHand::honest(edge).build(&mut rng());
        assert!(matches!(
            node(edge).accept(now(), &honest[..], &mut rng()),
            Ok(Admitted::Deliver(_))
        ));

        let (surb, pending) = prepared(&mut rng());
        let genuine = delivered(surb);
        let last = session_and_surb(pending.surb_id());
        let hostile = ByHand { routing: routing(3, 0, &last), ..ByHand::honest(edge) };
        let admitted = node(edge).accept(now(), &hostile.build(&mut rng())[..], &mut rng());
        let Ok(Admitted::DeliverToClient { session, wire }) = admitted else {
            panic!("{admitted:?}");
        };
        assert!(session == SESSION);
        assert!(open(&mut waiting([pending]), &wire).is_none());
        assert!(is_genuine(open(&mut waiting([prepared(&mut rng()).1]), &genuine)));
    }

    /// The other way round: a client that writes the command of a request at the
    /// end of its reply block, to make a mailbox send to another one. The last
    /// node looks for the zeros and finds noise: only `ks` could remove it.
    #[test]
    fn a_reply_sent_as_a_request_reaches_no_mailbox() {
        let genuine = arrivals(prepared(&mut rng()).0, &mut rng());
        let _ = passed_on(&genuine[3]);

        let cell = Request::new(Command::Fetch, prepared(&mut rng()).0, &[0; REQUEST_BODY_LEN]);
        let request = builder().wrap(&way_back(), cell, &mut rng()).unwrap();
        let mut surb = surb_bytes(&mut rng());
        surb[SURB_HEADER_AT..SURB_KEY_AT].copy_from_slice(&request.wire[HEADER_AT..PAYLOAD_AT]);
        let [.., last] = arrivals(Surb::from_bytes(&surb), &mut rng());
        let mut edge = back_node(HopPosition::Edge);
        assert_eq!(reason_of(&mut edge, &last), FORGED);
        // Refused for its payload, not for its header: the tag is in.
        assert_eq!(edge.replay_guard().remembered(), 1);
        assert!(edge.accept(now(), &genuine[3][..], &mut rng()).is_ok());
    }
}
