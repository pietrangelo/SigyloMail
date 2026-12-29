use std::{fmt, time::Duration};

use rand_core::CryptoRng;
use thiserror::Error;

use crate::{
    epoch::Epoch,
    frame::{Frame, Kind},
    layout::{
        FRAME_LEN, HEADER_LAYER_LEN, HEADER_LEN, MAX_HOP_DELAY_MS, MAX_HOPS, NODE_ID_LEN,
        PAYLOAD_LEN, REQUEST_LEN,
    },
    plaintext::Plaintext,
    replay::{ReplayError, ReplayGuard, ReplayTag},
};

/// Port: removes this node's layer of encryption, in two steps.
///
/// The replay check sits between them, because the payload may be decrypted only
/// for a frame that is new. Implementations uphold what the pipeline relies on:
/// - [`open_header`](Self::open_header) succeeds only if this node's layer is
///   authentic together with [`Frame::prefix`]. A KEM that decapsulates proves
///   nothing by itself: only the layer's MAC does;
/// - the replay tag is derived from the hop's KEM secret. It must not depend on
///   the header's filler or on the payload, which anyone on the way can change;
/// - `open_payload` returns [`Action::Deliver`] only if the payload opens with
///   [`PAYLOAD_CHECK_LEN`](crate::PAYLOAD_CHECK_LEN) zeros. A forwarding hop
///   cannot check the payload, so it does not have to.
pub trait FrameOpener {
    /// What the header yields: routing instructions and payload key. It should
    /// wipe itself on drop.
    type Instructions;

    /// Authenticates and decrypts this node's header layer.
    ///
    /// # Errors
    ///
    /// [`AuthenticationFailed`], without saying which check failed.
    fn open_header(
        &self,
        frame: &Frame<'_>,
    ) -> Result<Opened<Self::Instructions>, AuthenticationFailed>;

    /// Decrypts one layer of the payload and carries out the instructions.
    ///
    /// # Errors
    ///
    /// [`AuthenticationFailed`] if this is the last hop and the payload was
    /// changed on the way.
    fn open_payload(
        &self,
        instructions: Self::Instructions,
        frame: &Frame<'_>,
    ) -> Result<Action, AuthenticationFailed>;

    /// Destroys the private keys of every epoch before `oldest`.
    fn forget_before(&mut self, oldest: Epoch);
}

/// The frame is not authentic for this node and epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("authentication failed")]
pub struct AuthenticationFailed;

/// An authentic header that may still belong to a replay.
///
/// Its instructions are out of reach until a [`ReplayGuard`] has registered the
/// tag, so no caller can go on with a frame and forget the check.
pub struct Opened<I> {
    epoch: Epoch,
    replay_tag: ReplayTag,
    instructions: I,
}

impl<I> Opened<I> {
    /// What a [`FrameOpener`] found. `epoch` is the one just authenticated: a
    /// tag filed under another epoch would not stop a replay.
    #[must_use]
    pub const fn new(epoch: Epoch, replay_tag: ReplayTag, instructions: I) -> Self {
        Self { epoch, replay_tag, instructions }
    }

    /// Registers the frame and, if it is new, releases its instructions.
    ///
    /// # Errors
    ///
    /// The guard's [`ReplayError`]; the instructions are dropped.
    pub fn accept(self, guard: &mut impl ReplayGuard) -> Result<I, ReplayError> {
        guard.register(self.epoch, self.replay_tag)?;
        Ok(self.instructions)
    }
}

/// What the routing header asks a node to do.
pub enum Action {
    /// Pass the frame on.
    Forward(Relay),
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

/// How long a mix holds a frame, never beyond [`MAX_HOP_DELAY_MS`].
///
/// The sender chooses it: without a limit, a few clients could fill the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HopDelay(u32);

impl HopDelay {
    /// The delay, or `None` beyond the maximum.
    #[must_use]
    pub const fn from_millis(millis: u32) -> Option<Self> {
        if millis <= MAX_HOP_DELAY_MS { Some(Self(millis)) } else { None }
    }

    /// The delay.
    #[must_use]
    pub const fn get(self) -> Duration {
        Duration::from_millis(self.0 as u64)
    }
}

/// Header layers still to be opened after this hop: at least one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HopsLeft(usize);

impl HopsLeft {
    /// The number of layers, or `None` if no route has that many left here.
    #[must_use]
    pub const fn new(layers: usize) -> Option<Self> {
        if layers >= 1 && layers < MAX_HOPS { Some(Self(layers)) } else { None }
    }
}

/// What a forwarding hop found under its layer.
///
/// It is not a frame yet. The pipeline builds the frame, so that no
/// [`FrameOpener`] can address it to the wrong node or leave old filler in it.
pub struct Relay {
    /// Where it goes.
    pub next: NodeId,
    /// How long to hold it first.
    pub delay: HopDelay,
    /// How much of `header` means something.
    ///
    /// It must come from the layer just authenticated, because the pipeline cannot
    /// check it: too high lets old filler through, too low erases valid layers.
    pub hops_left: HopsLeft,
    /// The next layers, from the start of the field. The rest is overwritten.
    pub header: Box<[u8; HEADER_LEN]>,
    /// The payload without this hop's layer.
    pub payload: Box<[u8; PAYLOAD_LEN]>,
}

impl Relay {
    /// Replaces the whole filler, including what the previous hop wrote: any of
    /// it left in place would let two colluding hops mark a frame through an
    /// honest one.
    pub(crate) fn into_forward(mut self, epoch: Epoch, rng: &mut impl CryptoRng) -> Forward {
        let meaningful = self.hops_left.0.saturating_mul(HEADER_LAYER_LEN);
        if let Some(filler) = self.header.get_mut(meaningful..) {
            rng.fill_bytes(filler);
        }
        let wire = Frame {
            kind: Kind::Mix,
            epoch,
            dest: self.next.as_bytes(),
            header: &self.header,
            payload: &self.payload,
        }
        .to_bytes();
        Forward { next: self.next, delay: self.delay, wire }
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
