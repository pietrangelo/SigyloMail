//! SW-039: the known vector of a padded block. Everything else about padding is
//! tested in `src/core/padding.rs`.
#![allow(clippy::unwrap_used)]

mod support;

use sigylowire_core::{BLOB_PLAINTEXT_LEN, Plaintext};
use support::unhex;

const VECTOR: &str = include_str!("vectors/padded_block_v1.hex");

type Blob = Plaintext<BLOB_PLAINTEXT_LEN>;

#[test]
fn padding_matches_the_known_vector() {
    let block = Blob::pad(b"SigyloWire").unwrap();
    assert!(block.as_bytes().as_slice() == unhex(VECTOR));
    assert_eq!(block.unpad().unwrap().as_bytes(), b"SigyloWire");
}
