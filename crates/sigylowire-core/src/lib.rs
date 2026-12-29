//! Domain of SigyloWire: the fixed-size frame, padding, epochs, and the rules by
//! which a node admits or discards what it receives.
//!
//! This crate does no I/O, reads no clock, owns no random generator and contains
//! no cryptographic primitive. Time and randomness come in as arguments;
//! cryptography and durable storage come in through ports: [`FrameOpener`],
//! [`ReplayGuard`] and [`EpochLog`].
//!
//! ```text
//! bytes -> Frame::parse -> destination, epoch -> open header -> ReplayGuard
//!       -> open payload -> forward it, or hand the request to the mailbox
//! ```
#![forbid(unsafe_code)]

mod application;
mod core;

pub use crate::core::{
    Action, BLOB_PLAINTEXT_LEN, Command, Content, EPOCH_SECONDS, Epoch, EpochWindow, FRAME_LEN,
    Forward, Frame, FrameError, HEADER_LAYER_LEN, HEADER_LEN, HopDelay, HopsLeft, Kind,
    MAX_HOP_DELAY_MS, MAX_HOPS, MalformedRequest, NODE_ID_LEN, NodeId, PAYLOAD_CHECK_LEN,
    PAYLOAD_LEN, PREFIX_LEN, PaddingError, Plaintext, REPLAY_TAG_LEN, REQUEST_BODY_LEN,
    REQUEST_LEN, Relay, ReplayError, ReplayTag, Request, SURB_LEN, UnixTime,
};
pub use application::{
    Admitted, AuthenticationFailed, DiscardReason, Discarded, EpochKeys, EpochLog,
    EpochLogUnavailable, FrameOpener, InMemoryReplayGuard, KeyRefused, NodeIngress, Opened,
    ReplayGuard,
};
