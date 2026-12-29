//! The mixnet of SigyloWire: how a client wraps a request in one layer per node,
//! how each node removes its own, and how the reply finds its way back.
//!
//! This crate reads no clock, owns no random generator and contains no
//! cryptographic primitive. Randomness comes in as an argument; cryptography
//! comes in through ports: [`HybridKem`], [`KeyDerivation`], [`HeaderCipher`] and
//! [`PayloadCipher`].
//!
//! ```text
//! FrameBuilder::wrap    -> mix 1 -> mix 2 -> mix 3 -> edge -> mailbox
//! PendingReplies::open <- gateway <- mix 3 <- mix 2 <- mix 1 <- FrameBuilder::respond
//!                          LayerOpener at each one
//! ```
//!
//! [`FrameBuilder::surb`] prepares the second line at the client, inside the
//! request. To a mix the two are the same.
#![forbid(unsafe_code)]

mod application;
mod core;

pub use application::{
    builder::{FrameBuilder, OutgoingFrame},
    opener::{LayerInstructions, LayerOpener},
    pending::{PendingReplies, SurbIdInUse},
    ports::{HeaderCipher, HybridKem, KeyDerivation, LayerSuite, PayloadCipher, SuiteFailure},
};
pub use core::{
    layer::{HEADER_MAC_LEN, KEM_CIPHERTEXT_LEN, ROUTING_LEN},
    position::HopPosition,
    reply::PendingReply,
    route::{EdgeHop, MixHop, Route, RouteError},
    secrets::{HeaderKeys, LAYER_SECRET_LEN, LayerSecret, PAYLOAD_KEY_LEN, PayloadKey, Prk},
};
