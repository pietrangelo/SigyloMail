use std::{fmt, time::Duration};

use thiserror::Error;

use crate::{
    epoch::{Epoch, EpochWindow},
    frame::{Frame, FrameError},
    layout::FRAME_LEN,
    padding::{Content, PaddedBlock, PaddingError},
    replay::{ReplayError, ReplayGuard, ReplayTag},
    request::Command,
};

/// Port: removes this node's layer of encryption.
///
/// Implementations uphold what the rest of the pipeline relies on:
/// - nothing is returned unless the routing header is authentic for this node
///   **and** for `frame.epoch`, for instance by using one node key per epoch;
/// - [`Action::Deliver`] is returned only if the body is authentic too. A
///   forwarding hop cannot check the body, so it does not have to;
/// - the replay tag depends on the hop's shared secret and is the same every
///   time the same header is opened.
pub trait FrameOpener {
    /// Authenticates and decrypts one layer.
    ///
    /// # Errors
    ///
    /// [`AuthenticationFailed`], without saying which check failed.
    fn open(&self, frame: &Frame<'_>) -> Result<Opened, AuthenticationFailed>;
}

/// The frame is not authentic for this node and epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("authentication failed")]
pub struct AuthenticationFailed;

/// An authentic frame that may still be a replay.
pub struct Opened {
    /// Identity of the frame at this hop.
    pub replay_tag: ReplayTag,
    /// What the routing header asks this node to do.
    pub action: Action,
}

/// What the routing header asks a node to do.
pub enum Action {
    /// Pass the frame on.
    Forward(Forward),
    /// This node is the destination.
    Deliver(PaddedBlock),
}

/// Identifies the next node of a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HopId([u8; 32]);

impl HopId {
    /// Wraps a node identifier.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A frame ready for the next hop. Its `Debug` hides the route.
pub struct Forward {
    /// Where it goes.
    pub next: HopId,
    /// How long to hold it first.
    pub delay: Duration,
    /// What to send.
    pub wire: Box<[u8; FRAME_LEN]>,
}

impl fmt::Debug for Forward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Forward(<redacted>)")
    }
}

/// A fresh, authentic frame.
#[derive(Debug)]
pub enum Admitted {
    /// To be passed on.
    Forward(Forward),
    /// A request for this node.
    Deliver(Delivery),
}

/// A request for this node. Its `Debug` hides what was asked.
pub struct Delivery {
    epoch: Epoch,
    command: Command,
    content: Content,
}

impl fmt::Debug for Delivery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Delivery(<redacted>)")
    }
}

impl Delivery {
    /// Epoch the request was built for.
    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// What is asked.
    #[must_use]
    pub const fn command(&self) -> Command {
        self.command
    }

    /// The command's argument.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.content.as_bytes().split_first().map_or(&[], |(_, payload)| payload)
    }
}

/// A frame the node drops, without answering.
///
/// Its text is always the same, so that printing it in a reply or a log gives
/// nothing away. The cause is available through [`Discarded::reason`], for local
/// aggregate metrics only.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
#[error("frame discarded")]
pub struct Discarded(DiscardReason);

impl Discarded {
    /// The cause. It must not leave the node.
    #[must_use]
    pub const fn reason(&self) -> DiscardReason {
        self.0
    }
}

impl fmt::Debug for Discarded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Discarded")
    }
}

impl<E: Into<DiscardReason>> From<E> for Discarded {
    fn from(cause: E) -> Self {
        Self(cause.into())
    }
}

/// Why a frame was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum DiscardReason {
    /// Not a frame.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// Too old, or too far ahead.
    #[error("epoch outside the accepted window")]
    OutsideWindow,
    /// Forged, altered, or meant for someone else.
    #[error(transparent)]
    Authentication(#[from] AuthenticationFailed),
    /// Seen before, or impossible to prove fresh.
    #[error(transparent)]
    Replay(#[from] ReplayError),
    /// Authentic, but badly padded by its sender.
    #[error(transparent)]
    Padding(#[from] PaddingError),
    /// Authentic, but without a command this node knows.
    #[error("unknown command")]
    UnknownCommand,
}

/// Decides, frame by frame, what a node admits.
///
/// The order of the checks is the point:
/// 1. size, version and epoch, which are cheap and already public;
/// 2. authentication, before anything is remembered, so that forged frames can
///    neither fill the replay guard nor burn someone else's tag;
/// 3. freshness, before anything is released;
/// 4. padding and command, only for authentic, fresh, delivered frames.
pub struct NodeIngress<O, G> {
    opener: O,
    guard: G,
    window: EpochWindow,
}

impl<O: FrameOpener, G: ReplayGuard> NodeIngress<O, G> {
    /// Assembles a node. The window must match what the guard remembers: see
    /// the two constructors of [`EpochWindow`].
    pub const fn new(opener: O, guard: G, window: EpochWindow) -> Self {
        Self { opener, guard, window }
    }

    /// Admits or discards the bytes of one frame, received at `now`.
    ///
    /// # Errors
    ///
    /// [`Discarded`]: the caller drops the frame and stays silent.
    pub fn accept(&mut self, now: Epoch, bytes: &[u8]) -> Result<Admitted, Discarded> {
        self.window.advance_to(now);
        self.guard.forget_before(self.window.oldest());

        let frame = Frame::parse(bytes)?;
        if !self.window.accepts(frame.epoch) {
            return Err(DiscardReason::OutsideWindow.into());
        }
        let Opened { replay_tag, action } = self.opener.open(&frame)?;
        self.guard.register(frame.epoch, replay_tag)?;

        match action {
            Action::Forward(forward) => Ok(Admitted::Forward(forward)),
            Action::Deliver(block) => {
                let content = block.unpad()?;
                let command = content
                    .as_bytes()
                    .first()
                    .and_then(|code| Command::from_code(*code))
                    .ok_or(DiscardReason::UnknownCommand)?;
                Ok(Admitted::Deliver(Delivery { epoch: frame.epoch, command, content }))
            }
        }
    }

    /// The replay guard, for metrics.
    pub const fn replay_guard(&self) -> &G {
        &self.guard
    }
}
