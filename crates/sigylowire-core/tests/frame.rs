//! Wire layout: known vector, round trip, truncation, prefix canonicality.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod support;

use sigylowire_core::{
    Epoch, FRAME_LEN, Frame, FrameError, HEADER_LEN, Kind, NODE_ID_LEN, PAYLOAD_LEN,
};
use support::unhex;

const VECTOR: &str = include_str!("vectors/frame_v1.hex");

fn dest() -> [u8; NODE_ID_LEN] {
    std::array::from_fn(|i| u8::try_from(0xa0 + i).unwrap())
}

fn header() -> [u8; HEADER_LEN] {
    std::array::from_fn(|i| u8::try_from(i % 251).unwrap())
}

fn payload() -> [u8; PAYLOAD_LEN] {
    std::array::from_fn(|i| u8::try_from((i * 7 + 3) % 256).unwrap())
}

#[test]
fn encoding_matches_the_known_vector() {
    let frame = Frame {
        kind: Kind::Mix,
        epoch: Epoch::new(0x0102_0304),
        dest: &dest(),
        header: &header(),
        payload: &payload(),
    };
    assert!(frame.to_bytes().as_slice() == unhex(VECTOR));
}

#[test]
fn decoding_the_known_vector_recovers_every_field() {
    let bytes = unhex(VECTOR);
    let frame = Frame::parse(&bytes).unwrap();
    assert_eq!(frame.epoch, Epoch::new(0x0102_0304));
    assert_eq!(frame.kind, Kind::Mix);
    assert_eq!(*frame.dest, dest());
    assert!(*frame.header == header());
    assert!(*frame.payload == payload());
    assert_eq!(frame.prefix(), bytes[..8]);
}

mod adversary {
    use super::*;

    #[test]
    fn every_length_but_the_exact_one_is_rejected() {
        let mut bytes = unhex(VECTOR);
        bytes.push(0);
        for actual in (0..=FRAME_LEN + 1).filter(|n| *n != FRAME_LEN) {
            assert_eq!(
                Frame::parse(&bytes[..actual]).unwrap_err(),
                FrameError::WrongLength { actual }
            );
        }
    }

    /// Trappola D04. Whatever the value, each prefix byte has one meaning or none.
    #[test]
    fn every_undefined_prefix_value_is_rejected() {
        let parse_with = |offset: usize, value: u8| {
            let mut bytes = unhex(VECTOR);
            bytes[offset] = value;
            Frame::parse(&bytes).map(|frame| frame.kind)
        };
        let kinds = [Kind::Mix, Kind::Pad, Kind::Directory, Kind::Deliver];
        for value in 0..=255 {
            let only = |valid: u8, error| if value == valid { Ok(Kind::Mix) } else { Err(error) };
            assert_eq!(parse_with(0, value), only(1, FrameError::UnsupportedVersion(value)));
            assert_eq!(parse_with(2, value), only(1, FrameError::UnsupportedSuite(value)));
            assert_eq!(parse_with(3, value), only(0, FrameError::UnsupportedFlags(value)));
            let kind = kinds.into_iter().zip(1..).find(|(_, code)| *code == value);
            assert_eq!(
                parse_with(1, value),
                kind.map(|(kind, _)| kind).ok_or(FrameError::UnknownKind(value))
            );
        }
    }

    #[test]
    fn debug_output_shows_neither_route_nor_bytes() {
        let bytes = unhex(VECTOR);
        let frame = Frame::parse(&bytes).unwrap();
        assert_eq!(format!("{frame:?}"), "Frame(Mix, Epoch(16909060), <redacted>)");
    }

    /// Parsing cannot notice a flipped bit in an opaque field: it hands the changed
    /// value on faithfully. Noticing is the job of `FrameOpener` (see `ingress.rs`).
    #[test]
    fn parsing_alone_does_not_detect_a_flip_in_an_opaque_field() {
        let mut bytes = unhex(VECTOR);
        bytes[FRAME_LEN - 1] ^= 1;
        let frame = Frame::parse(&bytes).unwrap();
        assert!(*frame.payload != payload());
        assert!(frame.to_bytes().as_slice() == bytes);
    }
}
