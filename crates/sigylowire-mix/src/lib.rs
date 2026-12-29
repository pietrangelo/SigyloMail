//! The mixnet of SigyloWire: how a client wraps a request in one layer per node,
//! and how each node removes its own.
//!
//! This crate reads no clock, owns no random generator and contains no
//! cryptographic primitive. Randomness comes in as an argument; cryptography
//! comes in through ports: [`HybridKem`], [`KeyDerivation`], [`HeaderCipher`] and
//! [`PayloadCipher`].
//!
//! ```text
//! FrameBuilder::wrap -> mix 1 -> mix 2 -> mix 3 -> edge -> mailbox
//!                       LayerOpener at each one
//! ```
//!
//! Only the way of a request is here. The command that delivers a reply to a
//! client (`0x03`) is refused until reply blocks exist.
#![forbid(unsafe_code)]
// STUB: remove once the bodies use what the skeleton declares.
#![allow(dead_code)]

mod application;
mod core;

pub use application::{
    builder::{FrameBuilder, OutgoingFrame},
    opener::{KeyRefused, LayerInstructions, LayerOpener},
    ports::{HeaderCipher, HybridKem, KeyDerivation, LayerSuite, PayloadCipher},
};
pub use core::{
    layer::{HEADER_MAC_LEN, KEM_CIPHERTEXT_LEN, ROUTING_LEN},
    position::HopPosition,
    route::{MailboxHop, MixHop, Route, RouteError},
    secrets::{HeaderKeys, LAYER_SECRET_LEN, LayerSecret, PAYLOAD_KEY_LEN, PayloadKey, Prk},
};
