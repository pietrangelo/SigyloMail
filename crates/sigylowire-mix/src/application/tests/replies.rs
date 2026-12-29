//! The way back: reply block, response, gateway, client.

use sigylowire_core::{
    MalformedRequest, NODE_ID_LEN, Plaintext, RESPONSE_BODY_LEN, Response, SURB_KEY_LEN, SessionId,
    Status, SurbId,
};

use super::*;
use crate::{
    application::{
        fakes::{expand, toggle_layer},
        pending::{PendingReplies, SurbIdInUse},
    },
    core::reply::PendingReply,
};

const SESSION: SessionId = SessionId::new([0x5e; 16]);
/// `end(NOW) + 900 + 10,800`, SW-038.
const EXPIRY: u64 = 1_001 * 3_600 + 900 + 10_800;

fn builder(suite: &FakeSuite) -> FrameBuilder<FakeSuite> {
    FrameBuilder::new(suite.clone())
}

/// A reply block and its keys. Always the same: every draw is.
fn prepared() -> (Surb, PendingReply) {
    prepared_with(NOW, &mut FakeRng::default())
}

fn prepared_with(epoch: Epoch, rng: &mut FakeRng) -> (Surb, PendingReply) {
    builder(&FakeSuite::default()).surb(epoch, &route(), SESSION, rng).unwrap()
}

/// Another request's, with nothing in common but the route.
fn prepared_later() -> (Surb, PendingReply) {
    prepared_with(NOW, &mut FakeRng { fills: vec![0; 100] })
}

fn surb_id() -> SurbId {
    SurbId::new(FakeRng::draw(0)[..16].try_into().unwrap())
}

fn surb_key() -> [u8; SURB_KEY_LEN] {
    FakeRng::draw(1)[..32].try_into().unwrap()
}

fn response() -> Response {
    Response::new(Command::Fetch, Status::Ok, &[0x66; RESPONSE_BODY_LEN])
}

/// The reply as the node at `position` receives it.
fn reply_at(position: HopPosition, surb: Surb) -> Wire {
    let suite = FakeSuite::default();
    let mut wire = builder(&suite).respond(surb, &response()).unwrap().wire;
    for passed in HopPosition::ALL.into_iter().take_while(|passed| *passed != position) {
        wire = match node(&suite, passed).accept(now(), &wire[..], &mut FakeRng::default()) {
            Ok(Admitted::Forward(forward)) => forward.wire,
            other => panic!("the genuine reply stopped at {passed:?}: {other:?}"),
        };
    }
    wire
}

/// What the gateway sends to the client for the reply `wire`.
fn passed_on(suite: &FakeSuite, wire: &Wire) -> Wire {
    let mut gateway = node(suite, HopPosition::Edge);
    match gateway.accept(now(), &wire[..], &mut FakeRng::default()) {
        Ok(Admitted::DeliverToClient { session, wire }) => {
            assert!(session == SESSION);
            wire
        }
        other => panic!("not delivered to the client: {other:?}"),
    }
}

/// The genuine reply as the client receives it.
fn delivered(surb: Surb) -> Wire {
    passed_on(&FakeSuite::default(), &reply_at(HopPosition::Edge, surb))
}

/// A client that waits for the reply of `prepared`, and has made no call yet.
fn waiting(suite: &FakeSuite) -> PendingReplies<FakeSuite> {
    let mut replies = PendingReplies::new(suite.clone());
    replies.expect(prepared().1).unwrap();
    replies
}

fn open_at(
    replies: &mut PendingReplies<FakeSuite>,
    seconds: u64,
    wire: &Wire,
) -> Option<(SurbId, Response)> {
    replies.open(UnixTime::from_seconds(seconds), &Frame::parse(&wire[..]).unwrap())
}

fn open_now(replies: &mut PendingReplies<FakeSuite>, wire: &Wire) -> Option<(SurbId, Response)> {
    replies.open(now(), &Frame::parse(&wire[..]).unwrap())
}

/// Whether this is the genuine reply, whole.
fn is_genuine(opened: Option<(SurbId, Response)>) -> bool {
    opened.is_some_and(|(id, received)| {
        id == surb_id() && received.as_bytes() == response().as_bytes()
    })
}

/// Payload key of each node on the way back, by the specification.
fn layer_keys() -> [[u8; 192]; 4] {
    HopPosition::ALL
        .map(|position| by_the_book(&reply_at(position, prepared().0), position).payload)
}

/// `k_s` of section 6.5.
fn response_key() -> [u8; 192] {
    expand(&surb_key(), b"SigyloWire/1/surb")
}

fn response_key_derivation() -> Call {
    Call::Expand { prk: surb_key(), info: b"SigyloWire/1/surb".to_vec(), len: 192 }
}

/// `zero (16) | cell`.
fn inner() -> Vec<u8> {
    [&[0; 16][..], response().as_bytes()].concat()
}

/// Section 6.2: what the last node of the way back is told.
fn routing_to_client() -> [u8; ROUTING_LEN] {
    [&[3, 0, 0, 0, 0, 0, 0, 0][..], SESSION.as_bytes(), surb_id().as_bytes()]
        .concat()
        .try_into()
        .unwrap()
}

#[test]
fn a_response_crosses_three_mixes_and_the_gateway_and_opens_at_the_client() {
    let suite = FakeSuite::default();
    let (surb, pending) = prepared();
    let mut replies = PendingReplies::new(suite.clone());
    assert!(pending.surb_id() == surb_id());
    replies.expect(pending).unwrap();
    let OutgoingFrame { first_hop, mut wire } = builder(&suite).respond(surb, &response()).unwrap();
    assert_eq!(first_hop, id(HopPosition::First));
    let [mixes @ .., edge] = HopPosition::ALL;
    let nexts = [HopPosition::Second, HopPosition::Third, edge];
    for ((position, next), millis) in mixes.into_iter().zip(nexts).zip(DELAYS) {
        let admitted = node(&suite, position).accept(now(), &wire[..], &mut FakeRng::default());
        let Ok(Admitted::Forward(forward)) = admitted else {
            panic!("{position:?}: {admitted:?}");
        };
        assert_eq!(forward.next, id(next));
        assert_eq!(Some(forward.delay), HopDelay::from_millis(millis));
        wire = forward.wire;
    }
    let (id, received) = open_now(&mut replies, &passed_on(&suite, &wire)).unwrap();
    assert!(id == surb_id());
    assert_eq!((received.command(), received.status()), (Some(Command::Fetch), Status::Ok));
    assert!(received.body() == [0x66; RESPONSE_BODY_LEN]);
}

/// Identifier, key, then one new encapsulation per node from the gateway back to
/// the first mix, and nothing else that depends on the generator.
#[test]
fn a_surb_takes_its_identifier_its_key_and_four_draws_in_this_order() {
    let suite = FakeSuite::default();
    let mut rng = FakeRng::default();
    let (surb, pending) = builder(&suite).surb(NOW, &route(), SESSION, &mut rng).unwrap();
    assert_eq!(rng.fills, [16, 32, 64, 64, 64, 64]);
    assert!(pending.surb_id() == surb_id());
    assert_eq!(*surb.key.as_bytes(), surb_key());
    let encapsulated: Vec<_> = suite
        .take_calls()
        .into_iter()
        .filter(|call| matches!(call, Call::Encapsulate { .. }))
        .collect();
    let expected: Vec<_> = HopPosition::ALL
        .into_iter()
        .rev()
        .zip(2..)
        .map(|(position, index)| Call::Encapsulate {
            to: key(position),
            draw: FakeRng::draw(index).to_vec(),
        })
        .collect();
    assert_eq!(encapsulated, expected);
}

/// SW-021. The route decides the first hop, the caller the epoch.
#[test]
fn a_surb_names_its_epoch_and_the_first_mix_of_its_route() {
    for epoch in [999, 1_000, 1_001].map(Epoch::new) {
        let (surb, _) = prepared_with(epoch, &mut FakeRng::default());
        assert_eq!(surb.epoch, epoch);
        assert_eq!(surb.first_hop, id(HopPosition::First));
    }
}

/// Section 6.2, with the labels of a request: a mix must not be able to tell the
/// two apart. Exactly four derivations, and no payload key is used yet.
#[test]
fn the_layers_of_a_surb_derive_their_keys_like_those_of_a_request() {
    let suite = FakeSuite::default();
    let _ = builder(&suite).surb(NOW, &route(), SESSION, &mut FakeRng::default()).unwrap();
    let calls = suite.take_calls();
    let expected: Vec<_> = HopPosition::ALL
        .into_iter()
        .flat_map(|position| by_the_book(&reply_at(position, prepared().0), position).derivations)
        .collect();
    assert_eq!(derivations(&calls), derivations(&expected));
    assert!(!calls.iter().any(|call| matches!(call, Call::Encrypt { .. } | Call::Decrypt { .. })));
}

#[test]
fn every_layer_of_a_surb_seals_its_routing_and_the_layers_after_it() {
    let suite = FakeSuite::default();
    let _ = builder(&suite).surb(NOW, &route(), SESSION, &mut FakeRng::default()).unwrap();
    let sealed: Vec<_> = suite
        .take_calls()
        .into_iter()
        .filter_map(|call| match call {
            Call::Seal { enc, mac, ad, body } => Some((enc, mac, ad, body)),
            _ => None,
        })
        .collect();
    assert_eq!(sealed.len(), 4);
    for (position, (enc, mac, ad, body)) in HopPosition::ALL.into_iter().rev().zip(sealed) {
        let book = by_the_book(&reply_at(position, prepared().0), position);
        assert_eq!((enc, mac), (book.enc, book.mac));
        assert!(ad == book.associated_data());
        let (routing, next_layers) = body.split_at(ROUTING_LEN);
        let expected =
            if position == HopPosition::Edge { routing_to_client() } else { routing_of(position) };
        assert!(routing == expected, "{position:?}");
        assert_eq!(next_layers.len(), HEADER_LAYER_LEN * (4 - usize::from(position.index())));
    }
}

/// Section 6.5, what the mailbox does: one key, one layer, and the header of the
/// reply block as it is.
#[test]
fn a_response_leaves_under_the_key_and_the_header_of_its_surb() {
    let suite = FakeSuite::default();
    let (surb, _) = prepared();
    let header = surb.header.clone();
    let OutgoingFrame { first_hop, wire } = builder(&suite).respond(surb, &response()).unwrap();
    assert_eq!(
        suite.take_calls(),
        [
            response_key_derivation(),
            Call::Encrypt { key: response_key().to_vec(), payload: inner() },
        ]
    );
    let mut sent = inner();
    toggle_layer(&response_key(), &mut sent);
    assert_eq!(first_hop, id(HopPosition::First));
    assert!(wire[..PREFIX_LEN] == PREFIX);
    assert!(wire[PREFIX_LEN..HEADER_AT] == *first_hop.as_bytes());
    assert!(wire[HEADER_AT..PAYLOAD_AT] == header[..]);
    assert!(wire[PAYLOAD_AT..] == sent);
}

/// The responder has no clock to ask: the epoch in the frame is the one that the
/// header authenticates.
#[test]
fn a_reply_leaves_in_the_epoch_of_its_surb() {
    for epoch in [999, 1_000, 1_001].map(Epoch::new) {
        let (surb, _) = prepared_with(epoch, &mut FakeRng::default());
        let sent = builder(&FakeSuite::default()).respond(surb, &response()).unwrap();
        assert_eq!(Frame::parse(&sent.wire[..]).unwrap().epoch, epoch);
    }
}

/// Section 6.7: after the header, the gateway removes its own layer and that is
/// all. What it passes on is the payload it received under that single layer.
#[test]
fn the_gateway_only_removes_its_layer() {
    let edge = HopPosition::Edge;
    let wire = reply_at(edge, prepared().0);
    let suite = FakeSuite::default();
    let opener = opener(&suite, edge);
    let (_, instructions) = open(&opener, &wire).unwrap();
    assert!(!suite.take_calls().iter().any(|call| matches!(call, Call::Decrypt { .. })));

    let action = opener.open_payload(instructions, &Frame::parse(&wire[..]).unwrap());
    let Ok(Action::DeliverToClient { session, surb_id: id, payload }) = action else {
        panic!("not delivered to the client");
    };
    let key = by_the_book(&wire, edge).payload;
    assert_eq!(suite.take_calls(), [Call::Decrypt { key: key.to_vec() }]);
    assert!(session == SESSION && id == surb_id());
    let mut expected = wire[PAYLOAD_AT..].to_vec();
    toggle_layer(&key, &mut expected);
    assert!(payload[..] == expected);
}

/// `Dec(k_s, Enc(kp_1, Enc(kp_2, Enc(kp_3, Enc(kp_4, P)))))`: the gateway's layer
/// goes back on first. The double cannot tell orders apart by the result, so the
/// record of the calls does.
#[test]
fn the_client_puts_the_layers_back_from_the_gateway_to_the_first_mix() {
    let wire = delivered(prepared().0);
    let suite = FakeSuite::default();
    let mut replies = waiting(&suite);
    let _ = suite.take_calls();
    assert!(is_genuine(open_now(&mut replies, &wire)));

    let (derived, ciphers): (Vec<_>, Vec<_>) =
        suite.take_calls().into_iter().partition(|call| matches!(call, Call::Expand { .. }));
    assert_eq!(derived, [response_key_derivation()]);
    let mut payload = wire[PAYLOAD_AT..].to_vec();
    let mut expected = Vec::new();
    for key in layer_keys().iter().rev() {
        expected.push(Call::Encrypt { key: key.to_vec(), payload: payload.clone() });
        toggle_layer(key, &mut payload);
    }
    expected.push(Call::Decrypt { key: response_key().to_vec() });
    assert!(ciphers == expected);
}

/// Section 6.5: epoch, reserved bytes and header of the frame are the gateway's,
/// and mean nothing to the client.
#[test]
fn the_client_looks_only_at_the_identifier_and_the_payload() {
    let genuine = delivered(prepared().0);
    for (from, to) in [(4, 8), (24, 25), (39, 40), (24, HEADER_AT), (HEADER_AT, PAYLOAD_AT)] {
        let mut wire = genuine.clone();
        wire[from..to].fill(0xff);
        let opened = open_now(&mut waiting(&FakeSuite::default()), &wire);
        assert!(is_genuine(opened), "bytes {from} to {to}");
    }
}

/// SW-038. The last second and the one after it.
#[test]
fn keys_expire_at_their_exact_second() {
    let wire = delivered(prepared().0);
    for (seconds, opens) in [(EXPIRY - 1, true), (EXPIRY, false), (EXPIRY + 1, false)] {
        let mut replies = waiting(&FakeSuite::default());
        let opened = open_at(&mut replies, seconds, &wire);
        assert_eq!(is_genuine(opened), opens, "second {seconds}");
    }
}

/// Without a frame either. The later opening has an earlier time, so it can fail
/// only because the keys are gone.
#[test]
fn a_client_that_receives_nothing_can_forget_expired_keys() {
    let wire = delivered(prepared().0);
    for (seconds, opens) in [(EXPIRY - 1, true), (EXPIRY, false)] {
        let mut replies = waiting(&FakeSuite::default());
        replies.forget_expired(UnixTime::from_seconds(seconds));
        assert_eq!(is_genuine(open_now(&mut replies, &wire)), opens, "second {seconds}");
    }
}

/// Each reply expires with its own epoch.
#[test]
fn forgetting_an_expired_reply_keeps_those_of_later_epochs() {
    let next = Epoch::new(1_001);
    let next_hour = UnixTime::from_seconds(1_001 * EPOCH_SECONDS + EPOCH_SECONDS / 2);
    let suite = FakeSuite::default();
    let (surb, pending) = prepared_with(next, &mut FakeRng { fills: vec![0; 100] });
    let later_id = pending.surb_id();
    let mut wire = builder(&suite).respond(surb, &response()).unwrap().wire;
    for position in HopPosition::ALL {
        let mut opener = LayerOpener::new(suite.clone(), id(position), position);
        opener.install_key(next, private_key(position)).unwrap();
        let guard = InMemoryReplayGuard::new(64.try_into().unwrap());
        let window = EpochWindow::starting_at(next_hour);
        let mut node = NodeIngress::new(id(position), opener, guard, NoLog, window);
        wire = match node.accept(next_hour, &wire[..], &mut FakeRng::default()).unwrap() {
            Admitted::Forward(forward) => forward.wire,
            Admitted::DeliverToClient { wire, .. } => wire,
            other => panic!("{position:?}: {other:?}"),
        };
    }

    let mut replies = waiting(&suite);
    replies.expect(pending).unwrap();
    replies.forget_expired(UnixTime::from_seconds(EXPIRY + 3_599));
    assert!(open_now(&mut replies, &delivered(prepared().0)).is_none());
    let opened = open_at(&mut replies, EXPIRY + 3_599, &wire);
    assert!(opened.is_some_and(|(found, _)| found == later_id));
}

#[test]
fn several_replies_open_in_any_order_each_with_its_own_keys() {
    let (later_surb, later) = prepared_later();
    let later_id = later.surb_id();
    let wires = [delivered(later_surb), delivered(prepared().0)];
    let mut replies = waiting(&FakeSuite::default());
    replies.expect(later).unwrap();
    let ids = wires.map(|wire| open_now(&mut replies, &wire).map(|(id, _)| id));
    assert!(ids == [Some(later_id), Some(surb_id())]);
}

#[test]
fn debug_output_never_shows_keys_or_identifiers_of_a_reply() {
    let suite = FakeSuite::default();
    assert_eq!(format!("{:?}", PendingReplies::new(suite.clone())), "PendingReplies(<redacted>)");
    let (surb, pending) = prepared();
    assert_eq!(format!("{pending:?}"), "PendingReply(<redacted>)");
    let sent = builder(&suite).respond(surb, &response()).unwrap();
    assert_eq!(format!("{sent:?}"), "OutgoingFrame(<redacted>)");
}

mod adversary {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::*;

    /// SW-038. The second delivery of the very same frame.
    #[test]
    fn a_reply_opens_once() {
        let wire = delivered(prepared().0);
        let mut replies = waiting(&FakeSuite::default());
        assert!(is_genuine(open_now(&mut replies, &wire)));
        assert!(open_now(&mut replies, &wire).is_none());
    }

    /// SW-038. The keys go at the first delivery with their identifier, even if it
    /// does not open: the genuine one after it finds nothing.
    #[test]
    fn a_bad_payload_burns_the_keys_of_its_reply() {
        let genuine = delivered(prepared().0);
        assert!(is_genuine(open_now(&mut waiting(&FakeSuite::default()), &genuine)));
        for at in [0, 15] {
            let mut replies = waiting(&FakeSuite::default());
            let mut altered = genuine.clone();
            altered[PAYLOAD_AT + at] ^= 1;
            assert!(open_now(&mut replies, &altered).is_none());
            assert!(open_now(&mut replies, &genuine).is_none());
        }
    }

    /// Before opening, not after: even a library that panics leaves no keys.
    #[test]
    fn the_keys_are_gone_before_the_payload_is_opened() {
        let genuine = delivered(prepared().0);
        assert!(is_genuine(open_now(&mut waiting(&FakeSuite::default()), &genuine)));
        let suite = FakeSuite::lying(Lie::PanicsOnEncrypt);
        let mut replies = waiting(&suite);
        let outcome = catch_unwind(AssertUnwindSafe(|| open_now(&mut replies, &genuine).is_some()));
        assert!(outcome.is_err(), "the payload was never opened");
        suite.repent();
        assert!(open_now(&mut replies, &genuine).is_none());
    }

    /// Every call that opening makes. The suite works again afterwards, so only
    /// missing keys can stop the genuine reply.
    #[test]
    fn a_failing_suite_opens_nothing_and_burns_the_keys() {
        let genuine = delivered(prepared().0);
        let lies = [
            Lie::FailsToExpand(0),
            Lie::FailsToEncrypt(0),
            Lie::FailsToEncrypt(1),
            Lie::FailsToEncrypt(2),
            Lie::FailsToEncrypt(3),
            Lie::FailsToDecrypt,
        ];
        for (index, lie) in lies.into_iter().enumerate() {
            let suite = FakeSuite::lying(lie);
            let mut replies = waiting(&suite);
            assert!(open_now(&mut replies, &genuine).is_none(), "lie {index}");
            suite.repent();
            assert!(open_now(&mut replies, &genuine).is_none(), "lie {index}");
        }
        for harmless in [Lie::FailsToExpand(1), Lie::FailsToEncrypt(4)] {
            assert!(is_genuine(open_now(&mut waiting(&FakeSuite::lying(harmless)), &genuine)));
        }
    }

    /// Section 6.3: all 16 zeros count. After them, the first four bytes of the
    /// cell: with its high bit changed, none of them is valid either.
    #[test]
    fn every_check_byte_and_every_fixed_byte_of_the_cell_counts() {
        let wire = delivered(prepared().0);
        for dirty in 0..21 {
            let suite = FakeSuite::lying(Lie::DirtyPayload(dirty));
            let opened = open_now(&mut waiting(&suite), &wire);
            assert_eq!(opened.is_some(), dirty == 20, "byte {dirty}");
        }
    }

    /// The zeros are there and the cell is a request: its own, sent back.
    #[test]
    fn a_request_in_the_place_of_the_response_is_refused() {
        let genuine = delivered(prepared().0);
        assert!(is_genuine(open_now(&mut waiting(&FakeSuite::default()), &genuine)));
        // The layers of the double are masks, so the cell can be replaced under them.
        let mut wire = genuine;
        for ((byte, old), new) in
            wire[PAYLOAD_AT + 16..].iter_mut().zip(response().as_bytes()).zip(request().as_bytes())
        {
            *byte ^= old ^ new;
        }
        assert!(open_now(&mut waiting(&FakeSuite::default()), &wire).is_none());
    }

    /// `request` as its mailbox receives it, after three mixes.
    fn received(request: Request) -> RequestParts {
        let suite = FakeSuite::default();
        let rng = &mut FakeRng::default();
        let mut wire = builder(&suite).wrap(NOW, &route(), request, rng).unwrap().wire;
        for position in HopPosition::ALL {
            wire = match node(&suite, position).accept(now(), &wire[..], rng) {
                Ok(Admitted::Forward(forward)) => forward.wire,
                Ok(Admitted::Deliver(delivery)) => return delivery.into_parts().unwrap(),
                other => panic!("{position:?}: {other:?}"),
            };
        }
        panic!("the request reached no mailbox");
    }

    /// SW-037. Every unknown code and every bit of the reserved bytes. The reply
    /// block is always the same, so frames that differ would tell the causes apart.
    #[test]
    fn every_malformed_request_gets_the_same_refusal() {
        let mut refusal = [&[0; 16][..], &[0x80, 2, 0, 0], &[0; RESPONSE_BODY_LEN]].concat();
        toggle_layer(&response_key(), &mut refusal);
        let unknown = (0..=u8::MAX).filter(|code| !(1..=4).contains(code)).map(|code| (0, code));
        let reserved = (1..4).flat_map(|at| (0..8).map(move |bit| (at, 1 << bit)));
        for (at, value) in unknown.chain(reserved) {
            let honest = Request::new(Command::Fetch, prepared().0, &[0x44; REQUEST_BODY_LEN]);
            let mut cell = Plaintext::zeroed();
            cell.as_mut_bytes().copy_from_slice(honest.as_bytes());
            cell.as_mut_bytes()[at] = value;

            let RequestParts { command, surb, .. } = received(Request::from_plaintext(cell));
            assert_eq!(command, Err(MalformedRequest), "byte {at}: {value}");
            assert!(surb.to_bytes().as_bytes() == prepared().0.to_bytes().as_bytes());
            let sent = builder(&FakeSuite::default())
                .respond(surb, &Response::refusal_of_malformed_request())
                .unwrap();
            assert_eq!(sent.first_hop, id(HopPosition::First));
            assert!(sent.wire[HEADER_AT..PAYLOAD_AT] == prepared().0.header[..]);
            assert!(sent.wire[PAYLOAD_AT..] == refusal, "byte {at}: {value}");
        }
    }

    /// SW-038. An identifier that nobody waits for harms nobody.
    #[test]
    fn an_unknown_identifier_opens_nothing_and_burns_nothing() {
        let genuine = delivered(prepared().0);
        let mut replies = waiting(&FakeSuite::default());
        for bit in 0..128 {
            let mut unknown = genuine.clone();
            unknown[PREFIX_LEN + bit / 8] ^= 1 << (bit % 8);
            assert!(open_now(&mut replies, &unknown).is_none());
        }
        assert!(is_genuine(open_now(&mut replies, &genuine)));
    }

    /// Only a DELIVER frame names a reply. The others have other uses for the
    /// same bytes.
    #[test]
    fn a_frame_of_another_kind_opens_nothing_and_burns_nothing() {
        let genuine = delivered(prepared().0);
        let mut replies = waiting(&FakeSuite::default());
        for kind in [Kind::Mix, Kind::Pad, Kind::Directory] {
            let mut wire = genuine.clone();
            wire[1] = kind as u8;
            assert!(open_now(&mut replies, &wire).is_none(), "{kind:?}");
        }
        assert!(is_genuine(open_now(&mut replies, &genuine)));
    }

    /// Two replies under one name: the second would replace keys still in use.
    /// Its epoch differs, and with it every key.
    #[test]
    fn a_repeated_identifier_is_refused_and_the_first_reply_stays() {
        let genuine = delivered(prepared().0);
        let mut replies = waiting(&FakeSuite::default());
        let (_, repeated) = prepared_with(Epoch::new(1_001), &mut FakeRng::default());
        assert!(repeated.surb_id() == surb_id());
        assert_eq!(replies.expect(repeated), Err(SurbIdInUse));
        assert!(is_genuine(open_now(&mut replies, &genuine)));
    }

    /// A gateway that exchanges the names of two replies loses both, and the
    /// response of one request never passes for that of the other.
    #[test]
    fn a_response_does_not_open_under_the_keys_of_another_request() {
        let (later_surb, later) = prepared_later();
        let later_id = later.surb_id();
        let (mut mine, mut other) = (delivered(prepared().0), delivered(later_surb));
        let mut replies = waiting(&FakeSuite::default());
        replies.expect(later).unwrap();
        mine[8..24].copy_from_slice(later_id.as_bytes());
        other[8..24].copy_from_slice(surb_id().as_bytes());
        assert!(open_now(&mut replies, &mine).is_none());
        assert!(open_now(&mut replies, &other).is_none());
        assert!(open_now(&mut replies, &delivered(prepared().0)).is_none());
        assert!(open_now(&mut replies, &delivered(prepared_later().0)).is_none());
    }

    /// Any frame that arrives late cleans up, also one that opens nothing.
    #[test]
    fn a_delivery_for_somebody_else_forgets_expired_keys() {
        let genuine = delivered(prepared().0);
        for (seconds, opens) in [(EXPIRY - 1, true), (EXPIRY, false)] {
            let mut unknown = genuine.clone();
            unknown[PREFIX_LEN..PREFIX_LEN + NODE_ID_LEN].fill(0);
            let mut replies = waiting(&FakeSuite::default());
            assert!(open_at(&mut replies, seconds, &unknown).is_none());
            assert_eq!(is_genuine(open_now(&mut replies, &genuine)), opens);
        }
    }

    /// Section 6.3. The gateway of a client cannot check the zeros, and does not
    /// behave differently depending on the first bytes: they come out changed
    /// exactly as they went in.
    #[test]
    fn the_gateway_passes_on_a_changed_payload_without_noticing() {
        let genuine = reply_at(HopPosition::Edge, prepared().0);
        let untouched = passed_on(&FakeSuite::default(), &genuine);
        for at in [0, 7, 15, 16, 31, 6_000, PAYLOAD_LEN - 1] {
            let mut altered = genuine.clone();
            altered[PAYLOAD_AT + at] ^= 1;
            let mut expected = untouched.clone();
            expected[PAYLOAD_AT + at] ^= 1;
            let passed = passed_on(&FakeSuite::default(), &altered);
            assert!(passed[PAYLOAD_AT..] == expected[PAYLOAD_AT..], "byte {at}");
        }
        // Not even if its own cipher happens to leave 16 zeros there.
        let mut zeros = [0; PAYLOAD_LEN];
        toggle_layer(&by_the_book(&genuine, HopPosition::Edge).payload, &mut zeros);
        let mut wire = genuine;
        wire[PAYLOAD_AT..].copy_from_slice(&zeros);
        assert!(passed_on(&FakeSuite::default(), &wire)[PAYLOAD_AT..] == [0; PAYLOAD_LEN]);
    }

    #[test]
    fn a_gateway_that_cannot_decrypt_passes_nothing_on() {
        let wire = reply_at(HopPosition::Edge, prepared().0);
        let _ = passed_on(&FakeSuite::default(), &wire);
        let mut gateway = node(&FakeSuite::lying(Lie::FailsToDecrypt), HopPosition::Edge);
        let outcome = gateway.accept(now(), &wire[..], &mut FakeRng::default());
        assert_eq!(outcome.unwrap_err().reason(), FORGED);
        // Section 6.7: by then the tag is in.
        assert_eq!(gateway.replay_guard().remembered(), 1);
    }

    /// Five keys for each of four layers. A key that was not derived would be one
    /// that everybody knows, so nothing is done after the failure.
    #[test]
    fn no_surb_exists_if_a_key_was_not_derived() {
        let outcome = |failing| {
            let suite = FakeSuite::lying(Lie::FailsToExpand(failing));
            let made = builder(&suite).surb(NOW, &route(), SESSION, &mut FakeRng::default());
            (made.err(), suite.take_calls())
        };
        assert_eq!(outcome(20).0, None);
        for failing in 0..20 {
            let (error, calls) = outcome(failing);
            assert_eq!(error, Some(SuiteFailure), "expansion {failing}");
            assert!(matches!(calls.last(), Some(Call::Expand { .. })));
        }
    }

    /// Without its layer, the first mix would read the response.
    #[test]
    fn no_response_leaves_if_its_layer_was_not_added() {
        let sent = |lie| builder(&FakeSuite::lying(lie)).respond(prepared().0, &response()).err();
        for harmless in [Lie::FailsToExpand(1), Lie::FailsToEncrypt(1)] {
            assert_eq!(sent(harmless), None);
        }
        for lie in [Lie::FailsToExpand(0), Lie::FailsToEncrypt(0)] {
            assert_eq!(sent(lie), Some(SuiteFailure));
        }
    }
}
