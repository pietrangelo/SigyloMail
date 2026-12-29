//! Domain of SigyloWire: the fixed-size frame, padding, epochs, and the rules by
//! which a node admits or discards what it receives.
//!
//! This crate does no I/O, reads no clock, draws no randomness and contains no
//! cryptographic primitive. Time comes in as a [`UnixTime`] argument;
//! cryptography and durable storage come in through two ports, [`FrameOpener`]
//! and [`ReplayGuard`].
//!
//! ```text
//! bytes -> Frame::parse -> destination, epoch -> open header -> ReplayGuard
//!       -> open payload -> forward it, or hand the request to the mailbox
//! ```

mod epoch;
mod frame;
mod ingress;
mod layout;
mod opener;
mod padding;
mod plaintext;
mod replay;
mod request;

pub use epoch::{Epoch, EpochWindow, UnixTime};
pub use frame::{Frame, FrameError, Kind};
pub use ingress::{Admitted, DiscardReason, Discarded, NodeIngress};
pub use layout::{
    BLOB_PLAINTEXT_LEN, EPOCH_SECONDS, FRAME_LEN, HEADER_LAYER_LEN, HEADER_LEN, MAX_HOP_DELAY_MS,
    MAX_HOPS, NODE_ID_LEN, PAYLOAD_CHECK_LEN, PAYLOAD_LEN, PREFIX_LEN, REPLAY_TAG_LEN,
    REQUEST_BODY_LEN, REQUEST_LEN, SURB_LEN,
};
pub use opener::{Action, AuthenticationFailed, Forward, FrameOpener, HopDelay, NodeId, Opened};
pub use padding::{Content, PaddingError};
pub use plaintext::Plaintext;
pub use replay::{InMemoryReplayGuard, ReplayError, ReplayGuard, ReplayTag};
pub use request::{Command, MalformedRequest, Request};
