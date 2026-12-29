use std::fmt;

use thiserror::Error;

use crate::{
    epoch::{Epoch, EpochWindow, UnixTime},
    frame::{Frame, FrameError, Kind},
    opener::{Action, AuthenticationFailed, Forward, FrameOpener, NodeId},
    replay::{ReplayError, ReplayGuard},
    request::Request,
};

/// A fresh, authentic frame.
#[derive(Debug)]
pub enum Admitted {
    /// To be passed on.
    Forward(Forward),
    /// A request for this node.
    Deliver {
        /// Epoch the request was built for.
        epoch: Epoch,
        /// The request.
        request: Request,
    },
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
    /// Valid on a link with clients, not between nodes.
    #[error("frame kind not allowed on this link")]
    WrongKind,
    /// Too old, or too far ahead.
    #[error("epoch outside the accepted window")]
    OutsideWindow,
    /// Another node must open it.
    #[error("frame addressed to another node")]
    NotForThisNode,
    /// Forged, altered, or meant for another key.
    #[error(transparent)]
    Authentication(#[from] AuthenticationFailed),
    /// Seen before, or impossible to prove fresh.
    #[error(transparent)]
    Replay(#[from] ReplayError),
}

/// Decides, frame by frame, what a node admits from other nodes.
///
/// The order of the checks is the point:
/// 1. size, prefix, epoch and destination, which are cheap and already public;
/// 2. authentication, before anything is remembered, so that forged frames can
///    neither fill the replay guard nor burn someone else's tag;
/// 3. freshness, before anything is released.
pub struct NodeIngress<O, G> {
    id: NodeId,
    opener: O,
    guard: G,
    window: EpochWindow,
}

impl<O: FrameOpener, G: ReplayGuard> NodeIngress<O, G> {
    /// Assembles a node. The window must match what the guard remembers: see
    /// the two constructors of [`EpochWindow`].
    pub const fn new(id: NodeId, opener: O, guard: G, window: EpochWindow) -> Self {
        Self { id, opener, guard, window }
    }

    /// Admits or discards the bytes of one frame, received at `now`.
    ///
    /// # Errors
    ///
    /// [`Discarded`]: the caller drops the frame and stays silent.
    pub fn accept(&mut self, now: UnixTime, bytes: &[u8]) -> Result<Admitted, Discarded> {
        self.window.advance_to(now);
        // Keys first: an old key without its tags would allow replays.
        self.opener.forget_before(self.window.oldest());
        self.guard.forget_before(self.window.oldest());

        let frame = Frame::parse(bytes)?;
        if frame.kind != Kind::Mix {
            return Err(DiscardReason::WrongKind.into());
        }
        if !self.window.accepts(frame.epoch) {
            return Err(DiscardReason::OutsideWindow.into());
        }
        if frame.dest != self.id.as_bytes() {
            return Err(DiscardReason::NotForThisNode.into());
        }
        let action = self.opener.open(&frame)?.accept(&mut self.guard)?;

        Ok(match action {
            Action::Forward(forward) => Admitted::Forward(forward),
            Action::Deliver(plaintext) => Admitted::Deliver {
                epoch: frame.epoch,
                request: Request::from_plaintext(plaintext),
            },
        })
    }

    /// The replay guard, for metrics.
    pub const fn replay_guard(&self) -> &G {
        &self.guard
    }
}
