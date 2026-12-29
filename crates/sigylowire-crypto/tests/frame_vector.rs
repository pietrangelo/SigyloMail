//! One whole frame from `vectors/generate.py`, an implementation in Python that
//! was written from RFC 0001 and never saw this code.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod support;

use sigylowire_core::{
    Action, Epoch, EpochKeys, FRAME_LEN, Frame, FrameOpener, HEADER_LAYER_LEN, Kind, Plaintext,
    REQUEST_LEN, Request,
};
use sigylowire_crypto::PostQuantumSuite;
use sigylowire_mix::{FrameBuilder, HopPosition, HybridKem, KeyDerivation, LayerOpener, Prk};
use support::{HEADER_AT, Script, Tag, Vectors, hops, sha256, vector_route};

fn vector() -> Vectors {
    Vectors::parse(include_str!("vectors/layered_frame_v1.txt"))
}

fn epoch(vector: &Vectors) -> Epoch {
    let prefix: [u8; 8] = vector.array("prefix");
    assert_eq!(prefix[..4], [1, Kind::Mix as u8, 1, 0]);
    Epoch::new(u32::from_be_bytes(prefix[4..].try_into().unwrap()))
}

/// Every secret of section 6.2, step by step, so that a mismatch in the frame
/// shows where it starts.
#[test]
fn the_secrets_of_every_hop_match_the_reference() {
    let vector = vector();
    for hop in hops(&vector) {
        let suite = PostQuantumSuite;
        let key = hop.private_key();
        assert!(key.public_key().to_bytes()[..] == *hop.bytes("pk"));
        let mut script = Script(hop.bytes("eseed").to_vec());
        let (ciphertext, sent) = suite.encapsulate(&key.public_key(), &mut script);
        assert_eq!(suite.digest(&ciphertext[..]), hop.array("ct_sha256"));
        assert_eq!(*sent.as_bytes(), hop.array("ss"));
        assert_eq!(suite.decapsulate(&key, &ciphertext).unwrap().as_bytes(), sent.as_bytes());

        let prk = suite.extract(b"SigyloWire/1/layer", &sent);
        assert_eq!(*prk.as_bytes(), hop.array("prk"));
        let (prefix, position) = (vector.bytes("prefix"), [hop.position.index()]);
        let context = [prefix, hop.bytes("id"), &position, hop.bytes("ct_sha256")].concat();
        let header = Prk::new(suite.expand(&prk, &[b"header", &context]).unwrap());
        assert_eq!(*header.as_bytes(), hop.array("kh"));
        assert_eq!(*suite.expand::<32>(&header, &[b"enc"]).unwrap(), hop.array("ke"));
        assert_eq!(*suite.expand::<32>(&header, &[b"mac"]).unwrap(), hop.array("km"));
        assert_eq!(*suite.expand::<32>(&prk, &[b"replay", &context]).unwrap(), hop.array("rt"));
        let payload = suite.expand::<192>(&prk, &[b"payload", &context]).unwrap();
        assert_eq!(sha256(&payload[..]), hop.array("kp_sha256"));
    }
}

#[test]
fn the_builder_reproduces_the_reference_frame() {
    let vector = vector();
    let mut plaintext = Plaintext::<REQUEST_LEN>::zeroed();
    plaintext.as_mut_bytes().copy_from_slice(vector.bytes("cell"));
    let mut draws = Script(vector.bytes("draws").to_vec());

    let request = Request::from_plaintext(plaintext);
    assert_eq!(request.epoch(), epoch(&vector));

    let frame = FrameBuilder::new(PostQuantumSuite)
        .wrap(&vector_route(&vector), request, &mut draws)
        .unwrap();
    assert_eq!(frame.first_hop.as_bytes()[..], *vector.bytes("hop1.id"));
    assert!(frame.wire[..] == *vector.bytes("frame"));
    assert_eq!(draws.0, []);
}

/// Replay tag, next node, delay, next layers and payload at the four hops.
#[test]
fn every_hop_opens_the_reference_frame() {
    let vector = vector();
    let mut wire: Box<[u8; FRAME_LEN]> = Box::new(vector.array("frame"));
    for (hop, layers_left) in hops(&vector).into_iter().zip([3, 2, 1, 0]) {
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
                let layers = &relay.header[..layers_left * HEADER_LAYER_LEN];
                assert_eq!(sha256(layers), hop.array("header_sha256"));
                assert_eq!(sha256(&relay.payload[..]), hop.array("payload_sha256"));
                // Any filler gives the same values at the next hop.
                let mut next = Frame {
                    kind: Kind::Mix,
                    epoch: frame.epoch,
                    dest: relay.next.as_bytes(),
                    header: &relay.header,
                    payload: &relay.payload,
                }
                .to_bytes();
                let filler_at = HEADER_AT + layers_left * HEADER_LAYER_LEN;
                next[filler_at..HEADER_AT + 4 * HEADER_LAYER_LEN].fill(0xf0 + hop.position.index());
                Some(next)
            }
            Action::Deliver(plaintext) => {
                assert_eq!(hop.position, HopPosition::Edge);
                assert!(plaintext.as_bytes()[..] == *vector.bytes("cell"));
                None
            }
            Action::DeliverToClient { .. } => panic!("a request taken for a reply"),
        };
        match next {
            Some(next) => wire = next,
            None => assert_eq!(layers_left, 0),
        }
    }
}
