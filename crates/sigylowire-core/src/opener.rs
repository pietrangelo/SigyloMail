use std::{fmt, time::Duration};

use thiserror::Error;

use crate::{
    epoch::Epoch,
    frame::Frame,
    layout::{FRAME_LEN, NODE_ID_LEN, REQUEST_LEN},
    plaintext::Plaintext,
    replay::{ReplayError, ReplayGuard, ReplayTag},
};

/// Port: removes this node's layer of encryption.
///
/// Implementations uphold what the rest of the pipeline relies on:
/// - nothing is returned unless this node's header layer is authentic together
///   with [`Frame::prefix`]. A KEM that decapsulates proves nothing by itself:
///   only the layer's AEAD does;
/// - [`Action::Deliver`] is returned only if the payload is authentic too, that
///   is, if it opens with [`PAYLOAD_CHECK_LEN`](crate::PAYLOAD_CHECK_LEN) zeros.
///   A forwarding hop cannot check the payload, so it does not have to;
/// - the replay tag is derived from the hop's KEM secret. It must not depend on
///   the header's filler or on the payload, which anyone on the way can change.
pub trait FrameOpener {
    /// Authenticates and decrypts one layer.
    ///
    /// # Errors
    ///
    /// [`AuthenticationFailed`], without saying which check failed.
    fn open(&self, frame: &Frame<'_>) -> Result<Opened, AuthenticationFailed>;

    /// Destroys the private keys of every epoch before `oldest`.
    fn forget_before(&mut self, oldest: Epoch);
}

/// The frame is not authentic for this node and epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("authentication failed")]
pub struct AuthenticationFailed;

/// An authentic frame that may still be a replay.
///
/// Its action is out of reach until a [`ReplayGuard`] has registered the tag, so
/// no caller can forward or deliver a frame and forget the check.
pub struct Opened {
    epoch: Epoch,
    replay_tag: ReplayTag,
    action: Action,
}

impl Opened {
    /// What a [`FrameOpener`] found. `epoch` is the one just authenticated: a
    /// tag filed under another epoch would not stop a replay.
    #[must_use]
    pub const fn new(epoch: Epoch, replay_tag: ReplayTag, action: Action) -> Self {
        Self { epoch, replay_tag, action }
    }

    /// Registers the frame and, if it is new, releases its action.
    ///
    /// # Errors
    ///
    /// The guard's [`ReplayError`]; the action is destroyed.
    pub fn accept(self, guard: &mut impl ReplayGuard) -> Result<Action, ReplayError> {
        guard.register(self.epoch, self.replay_tag)?;
        Ok(self.action)
    }
}

/// What the routing header asks a node to do.
pub enum Action {
    /// Pass the frame on.
    Forward(Forward),
    /// This node is the destination: the payload without its check zeros.
    Deliver(Plaintext<REQUEST_LEN>),
}

/// Identifies a node of the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeId([u8; NODE_ID_LEN]);

impl NodeId {
    /// Wraps a node identifier.
    #[must_use]
    pub const fn new(bytes: [u8; NODE_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; NODE_ID_LEN] {
        &self.0
    }
}

/// How long a mix holds a frame, never beyond the network's maximum.
///
/// The sender chooses it, so without a limit it could make a node keep frames
/// for ever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HopDelay(Duration);

impl HopDelay {
    /// The delay, or `None` beyond `max`.
    #[must_use]
    pub fn new(delay: Duration, max: Duration) -> Option<Self> {
        (delay <= max).then_some(Self(delay))
    }

    /// The delay.
    #[must_use]
    pub const fn get(self) -> Duration {
        self.0
    }
}

/// A frame ready for the next hop. Its `Debug` hides the route.
pub struct Forward {
    /// Where it goes.
    pub next: NodeId,
    /// How long to hold it first.
    pub delay: HopDelay,
    /// What to send.
    pub wire: Box<[u8; FRAME_LEN]>,
}

impl fmt::Debug for Forward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Forward(<redacted>)")
    }
}
