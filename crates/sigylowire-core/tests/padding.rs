//! SW-039: deterministic padding and its strict inverse.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod support;

use sigylowire_core::{BLOB_PLAINTEXT_LEN, PaddingError, Plaintext};
use support::unhex;

const VECTOR: &str = include_str!("vectors/padded_block_v1.hex");

type Blob = Plaintext<BLOB_PLAINTEXT_LEN>;
const MAX_CONTENT_LEN: usize = BLOB_PLAINTEXT_LEN - 2;

fn block_of(bytes: &[u8; BLOB_PLAINTEXT_LEN]) -> Blob {
    let mut block = Blob::zeroed();
    *block.as_mut_bytes() = *bytes;
    block
}

#[test]
fn padding_matches_the_known_vector() {
    let block = Blob::pad(b"SigyloWire").unwrap();
    assert!(block.as_bytes().as_slice() == unhex(VECTOR));
    assert_eq!(block.unpad().unwrap().as_bytes(), b"SigyloWire");
}

#[test]
fn every_admissible_length_round_trips() {
    let content = [0xff; MAX_CONTENT_LEN];
    for len in 0..=MAX_CONTENT_LEN {
        let block = Blob::pad(&content[..len]).unwrap();
        assert!(*block.unpad().unwrap().as_bytes() == content[..len]);
    }
}

#[test]
fn content_beyond_the_maximum_is_refused_not_truncated() {
    let actual = MAX_CONTENT_LEN + 1;
    assert_eq!(
        Blob::pad(&vec![0; actual]).unwrap_err(),
        PaddingError::ContentTooLong { actual, max: MAX_CONTENT_LEN }
    );
}

#[test]
fn a_declared_length_beyond_the_block_is_malformed() {
    for declared in [MAX_CONTENT_LEN + 1, BLOB_PLAINTEXT_LEN, usize::from(u16::MAX)] {
        let mut bytes = [0; BLOB_PLAINTEXT_LEN];
        bytes[..2].copy_from_slice(&u16::try_from(declared).unwrap().to_be_bytes());
        assert_eq!(block_of(&bytes).unpad().unwrap_err(), PaddingError::Malformed);
    }
}

#[test]
fn any_non_zero_padding_byte_is_malformed() {
    let valid = *Blob::pad(b"abc").unwrap().as_bytes();
    for offset in 5..BLOB_PLAINTEXT_LEN {
        let mut bytes = valid;
        bytes[offset] = 0x80;
        assert_eq!(block_of(&bytes).unpad().unwrap_err(), PaddingError::Malformed);
    }
}

#[test]
fn debug_output_never_shows_plaintext() {
    let block = Blob::pad(&[0xab; 4]).unwrap();
    assert_eq!(format!("{block:?}"), "Plaintext(<redacted>)");
    assert_eq!(format!("{:?}", block.unpad().unwrap()), "Content(<redacted>)");
}

#[test]
fn the_smallest_and_the_largest_block_work_too() {
    assert_eq!(Plaintext::<3>::pad(b"a").unwrap().unpad().unwrap().as_bytes(), b"a");
    let content = [1; 0xffff - 2];
    let block = Plaintext::<0xffff>::pad(&content).unwrap();
    assert!(*block.unpad().unwrap().as_bytes() == content);
}
