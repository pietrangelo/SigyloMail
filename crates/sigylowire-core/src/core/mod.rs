//! Core ring: immutable values, the wire format and deterministic rules.
//! No port, no clock, no random generator.

mod epoch;
mod frame;
mod layout;
mod padding;
mod plaintext;
mod replay;
mod request;
mod routing;

pub use epoch::{Epoch, EpochWindow, UnixTime};
pub use frame::{Frame, FrameError, Kind};
pub use layout::{
    BLOB_PLAINTEXT_LEN, EPOCH_SECONDS, FRAME_LEN, HEADER_LAYER_LEN, HEADER_LEN, MAX_HOP_DELAY_MS,
    MAX_HOPS, NODE_ID_LEN, PAYLOAD_CHECK_LEN, PAYLOAD_LEN, PREFIX_LEN, REPLAY_TAG_LEN,
    REQUEST_BODY_LEN, REQUEST_LEN, SURB_LEN,
};
pub use padding::{Content, PaddingError};
pub use plaintext::Plaintext;
pub use replay::{ReplayError, ReplayTag};
pub use request::{Command, MalformedRequest, Request};
pub use routing::{Action, Forward, HopDelay, HopsLeft, NodeId, Relay};
