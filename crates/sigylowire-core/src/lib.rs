//! Domain of SigyloWire: the fixed-size frame, its padding, epochs, and the
//! rules by which a node admits or discards what it receives.
//!
//! This crate does no I/O, reads no clock, draws no randomness and contains no
//! cryptographic primitive. Time comes in as an [`Epoch`] argument; cryptography
//! and durable storage come in through two ports, [`FrameOpener`] and
//! [`ReplayGuard`].
//!
//! ```text
//! bytes -> Frame::parse -> epoch window -> FrameOpener -> ReplayGuard
//!       -> forward to the next hop, or unpad and read the command
//! ```

mod epoch;
mod frame;
mod ingress;
mod layout;
mod padding;
mod replay;
mod request;

pub use epoch::{Epoch, EpochWindow};
pub use frame::{Frame, FrameError};
pub use ingress::{
    Action, Admitted, AuthenticationFailed, Delivery, DiscardReason, Discarded, Forward,
    FrameOpener, HopId, NodeIngress, Opened,
};
pub use layout::{
    BLOCK_LEN, BODY_LEN, DELIVERY_OVERHEAD, EPOCH_SECONDS, FRAME_LEN, MAX_CONTENT_LEN, PREFIX_LEN,
    REPLAY_TAG_LEN, ROUTING_LEN,
};
pub use padding::{Content, PaddedBlock, PaddingError};
pub use replay::{InMemoryReplayGuard, ReplayError, ReplayGuard, ReplayTag};
pub use request::{Command, encode_request};
