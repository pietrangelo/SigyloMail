//! One reply block and its response from `vectors/generate.py`, an implementation
//! in Python that was written from RFC 0001 and never saw this code.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod support;

use sigylowire_core::{
    Action, Admitted, Command, EPOCH_SECONDS, Epoch, EpochKeys, FRAME_LEN, Frame, FrameOpener,
    HEADER_LEN, Kind, Plaintext, Response, SessionId, Status, Surb, SurbId, UnixTime,
};
use sigylowire_crypto::PostQuantumSuite;
use sigylowire_mix::{FrameBuilder, HopPosition, LayerOpener, PendingReplies, PendingReply};
use support::{
    HEADER_AT, PAYLOAD_AT, Script, Tag, Vectors, hops, ingress, rng, sha256, vector_route,
};

fn vector() -> Vectors {
    Vectors::parse(include_str!("vectors/reply_v1.txt"))
}

fn epoch(vector: &Vectors) -> Epoch {
    Epoch::new(u32::from_be_bytes(vector.array("epoch")))
}

/// The middle of the epoch of the vector.
fn now(vector: &Vectors) -> UnixTime {
    UnixTime::from_seconds(u64::from(epoch(vector).get()) * EPOCH_SECONDS + EPOCH_SECONDS / 2)
}

fn session(vector: &Vectors) -> SessionId {
    SessionId::new(vector.array("session_id"))
}

fn surb_id(vector: &Vectors) -> SurbId {
    SurbId::new(vector.array("surb_id"))
}

/// What the builder makes of the draws of the vector, and what is left of them.
fn prepared(vector: &Vectors) -> (Surb, PendingReply, Vec<u8>) {
    let mut draws = Script(vector.bytes("draws").to_vec());
    let (surb, pending) = FrameBuilder::new(PostQuantumSuite)
        .surb(epoch(vector), &vector_route(vector), session(vector), &mut draws)
        .unwrap();
    (surb, pending, draws.0)
}

/// A frame of the vector at the client: what its gateway sends for `payload`.
fn deliver_frame(vector: &Vectors, payload: &[u8]) -> Box<[u8; FRAME_LEN]> {
    let mut wire = Box::new([0; FRAME_LEN]);
    wire[..4].copy_from_slice(&[0x01, 0x04, 0x01, 0x00]);
    wire[4..8].copy_from_slice(vector.bytes("epoch"));
    wire[8..24].copy_from_slice(vector.bytes("surb_id"));
    wire[PAYLOAD_AT..].copy_from_slice(payload);
    wire
}

#[test]
fn the_builder_reproduces_the_reference_surb() {
    let vector = vector();
    let (surb, pending, left) = prepared(&vector);
    assert!(pending.surb_id() == surb_id(&vector));
    assert_eq!(surb.key.as_bytes()[..], *vector.bytes("ks"));
    assert_eq!(surb.first_hop.as_bytes()[..], *vector.bytes("hop1.id"));
    assert!(surb.to_bytes().as_bytes()[..] == *vector.bytes("surb"));
    assert_eq!(left, []);
}

/// The mailbox knows only the bytes of the reply block and what it answers.
#[test]
fn the_reference_response_leaves_as_the_reference_frame() {
    let vector = vector();
    let cell = vector.bytes("cell");
    let response = Response::new(Command::Fetch, Status::Ok, cell[4..].try_into().unwrap());
    assert!(response.as_bytes()[..] == *cell);
    let surb = Surb::from_bytes(&vector.array("surb"));
    let sent = FrameBuilder::new(PostQuantumSuite).respond(surb, &response).unwrap();
    assert_eq!(sent.first_hop.as_bytes()[..], *vector.bytes("hop1.id"));
    assert!(sent.wire[..] == *vector.bytes("frame"));
}

/// Replay tag, routing and payload at the three mixes and at the gateway.
#[test]
fn every_hop_opens_the_reference_response() {
    let vector = vector();
    let mut wire: Box<[u8; FRAME_LEN]> = Box::new(vector.array("frame"));
    for hop in hops(&vector) {
        let mut opener = LayerOpener::new(PostQuantumSuite, hop.id(), hop.position);
        opener.install_key(epoch(&vector), hop.private_key()).unwrap();
        let frame = Frame::parse(&wire[..]).unwrap();
        let mut tag = Tag(None);
        let instructions = opener.open_header(&frame).unwrap().accept(&mut tag).unwrap();
        assert_eq!(tag.0, Some((epoch(&vector), hop.array("rt"))));

        let next = match opener.open_payload(instructions, &frame).unwrap() {
            Action::Forward(relay) => {
                assert_eq!(relay.next.as_bytes()[..], hop.bytes("routing")[8..]);
                assert_eq!(relay.delay, hop.delay());
                assert_eq!(Some(relay.hops_left), hop.position.hops_left());
                assert_eq!(sha256(&relay.payload[..]), hop.array("payload_sha256"));
                Frame {
                    kind: Kind::Mix,
                    epoch: frame.epoch,
                    dest: relay.next.as_bytes(),
                    header: &relay.header,
                    payload: &relay.payload,
                }
                .to_bytes()
            }
            Action::DeliverToClient { session: found, surb_id: id, payload } => {
                assert_eq!(hop.position, HopPosition::Edge);
                assert!(found == session(&vector) && id == surb_id(&vector));
                assert_eq!(sha256(&payload[..]), hop.array("payload_sha256"));
                assert!(payload[..] == *vector.bytes("delivered"));
                return;
            }
            Action::Deliver(_) => panic!("a reply taken for a request"),
        };
        wire = next;
    }
    panic!("the reply never reached a client");
}

/// The whole node, at the gateway: the DELIVER frame of section 6.5.
#[test]
fn the_gateway_delivers_the_reference_payload() {
    let vector = vector();
    let mut wire: Box<[u8; FRAME_LEN]> = Box::new(vector.array("frame"));
    for hop in hops(&vector) {
        let mut opener = LayerOpener::new(PostQuantumSuite, hop.id(), hop.position);
        opener.install_key(epoch(&vector), hop.private_key()).unwrap();
        let mut node = ingress(hop.id(), opener, now(&vector));
        match node.accept(now(&vector), &wire[..], &mut rng()).unwrap() {
            Admitted::Forward(forward) => wire = forward.wire,
            Admitted::DeliverToClient { session: found, wire } => {
                assert!(found == session(&vector));
                let expected = deliver_frame(&vector, vector.bytes("delivered"));
                assert!(wire[..HEADER_AT] == expected[..HEADER_AT]);
                assert!(wire[PAYLOAD_AT..] == expected[PAYLOAD_AT..]);
                assert!(wire[HEADER_AT..HEADER_AT + HEADER_LEN] != [0; HEADER_LEN]);
                return;
            }
            Admitted::Deliver(_) => panic!("a reply taken for a request"),
        }
    }
    panic!("the reply never reached a client");
}

#[test]
fn the_client_opens_the_reference_payload() {
    let vector = vector();
    let mut replies = PendingReplies::new(PostQuantumSuite);
    replies.expect(prepared(&vector).1).unwrap();
    let wire = deliver_frame(&vector, vector.bytes("delivered"));
    let opened = replies.open(now(&vector), &Frame::parse(&wire[..]).unwrap());
    let (id, response) = opened.unwrap();
    assert!(id == surb_id(&vector));
    assert_eq!((response.command(), response.status()), (Some(Command::Fetch), Status::Ok));
    assert!([&[0; 16][..], response.as_bytes()].concat() == vector.bytes("inner"));
}

/// The reference cell reads back as it is, outside the frame too.
#[test]
fn the_reference_cell_is_a_response() {
    let vector = vector();
    let mut plaintext = Plaintext::zeroed();
    plaintext.as_mut_bytes().copy_from_slice(vector.bytes("cell"));
    let response = Response::from_plaintext(plaintext).unwrap();
    assert_eq!((response.command(), response.status()), (Some(Command::Fetch), Status::Ok));
    assert!(response.body() == &vector.bytes("cell")[4..]);
}
