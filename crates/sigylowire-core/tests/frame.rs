//! Wire layout: known vector, round trip, truncation, prefix canonicality.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use sigylowire_core::{BODY_LEN, Epoch, FRAME_LEN, Frame, FrameError, ROUTING_LEN};
use support::unhex;

const VECTOR: &str = include_str!("vectors/frame_v1.hex");

fn routing() -> [u8; ROUTING_LEN] {
    std::array::from_fn(|i| u8::try_from(i % 251).unwrap())
}

fn body() -> [u8; BODY_LEN] {
    std::array::from_fn(|i| u8::try_from((i * 7 + 3) % 256).unwrap())
}

#[test]
fn encoding_matches_the_known_vector() {
    let frame = Frame { epoch: Epoch::new(0x0102_0304), routing: &routing(), body: &body() };
    assert!(frame.to_bytes().as_slice() == unhex(VECTOR));
}

#[test]
fn decoding_the_known_vector_recovers_every_field() {
    let bytes = unhex(VECTOR);
    let frame = Frame::parse(&bytes).unwrap();
    assert_eq!(frame.epoch, Epoch::new(0x0102_0304));
    assert!(*frame.routing == routing());
    assert!(*frame.body == body());
}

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

#[test]
fn unknown_version_flags_and_reserved_bytes_are_rejected() {
    let error_with = |offset: usize, value: u8| {
        let mut bytes = unhex(VECTOR);
        bytes[offset] = value;
        Frame::parse(&bytes).unwrap_err()
    };
    for value in (0..=255).filter(|v| *v != 1) {
        assert_eq!(error_with(0, value), FrameError::UnsupportedVersion(value));
    }
    for value in 1..=255 {
        assert_eq!(error_with(1, value), FrameError::UnsupportedFlags(value));
        assert_eq!(error_with(2, value), FrameError::ReservedNotZero);
        assert_eq!(error_with(3, value), FrameError::ReservedNotZero);
    }
}

/// Parsing cannot notice a flipped bit in an opaque field: it hands the changed
/// value on faithfully. Noticing is the job of `FrameOpener` (see `ingress.rs`).
#[test]
fn parsing_alone_does_not_detect_a_flip_in_an_opaque_field() {
    let mut bytes = unhex(VECTOR);
    bytes[FRAME_LEN - 1] ^= 1;
    let frame = Frame::parse(&bytes).unwrap();
    assert!(*frame.body != body());
    assert!(frame.to_bytes().as_slice() == bytes);
}
