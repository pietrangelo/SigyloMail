use std::fmt;

use rand_core::CryptoRng;
use thiserror::Error;

use super::ports::{
    AuthenticationFailed, EpochKeys, EpochLog, EpochLogUnavailable, FrameOpener, KeyRefused,
    ReplayGuard,
};
use crate::core::{
    Action, Delivery, Epoch, EpochWindow, FRAME_LEN, Forward, Frame, FrameError, Kind, NodeId,
    ReplayError, Request, SessionId, UnixTime, frame_for_client,
};

/// A fresh, authentic frame.
pub enum Admitted {
    /// To be passed on.
    Forward(Forward),
    /// A request for the mailbox of this node.
    Deliver(Delivery),
    /// A reply for a client of this node. If the session is unknown or closed, the
    /// caller drops it and stays silent.
    DeliverToClient {
        /// The connection of the client.
        session: SessionId,
        /// What to send: a [`Kind::Deliver`] frame, in the layout of section 6.5.
        /// Its epoch is that of the frame just opened, its header is all new
        /// filler, and its payload was not checked: nobody but the client can.
        wire: Box<[u8; FRAME_LEN]>,
    },
}

impl fmt::Debug for Admitted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forward(forward) => f.debug_tuple("Forward").field(forward).finish(),
            Self::Deliver(delivery) => f.debug_tuple("Deliver").field(delivery).finish(),
            Self::DeliverToClient { .. } => f.write_str("DeliverToClient(<redacted>)"),
        }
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
    /// Valid on a link with clients, not between nodes.
    #[error("frame kind not allowed on this link")]
    WrongKind,
    /// Another node must open it.
    #[error("frame addressed to another node")]
    NotForThisNode,
    /// Too old, or too far ahead.
    #[error("epoch outside the accepted window")]
    OutsideWindow,
    /// Forged, altered, or meant for another key.
    #[error(transparent)]
    Authentication(#[from] AuthenticationFailed),
    /// Authentic, but a restart could not prove later that it was accepted.
    #[error(transparent)]
    EpochLog(#[from] EpochLogUnavailable),
    /// Seen before, or impossible to prove fresh.
    #[error(transparent)]
    Replay(#[from] ReplayError),
}

/// Decides, frame by frame, what a node admits from other nodes.
///
/// The order of the checks is the point:
/// 1. size, prefix, destination and epoch, which are cheap and already public;
/// 2. the header, before anything is remembered, so that forged frames can
///    neither fill the replay guard nor burn someone else's tag;
/// 3. freshness, before the payload is touched;
/// 4. the payload. A copy of a genuine frame with a changed payload does burn
///    its tag: whoever can do that on the way could also just drop the frame.
///
/// Limiting the rate of each link comes before all this and is up to the caller.
pub struct NodeIngress<O, G, L> {
    id: NodeId,
    opener: O,
    guard: G,
    log: L,
    /// What this run has already written to `log`.
    recorded: Option<Epoch>,
    window: EpochWindow,
}

impl<O: FrameOpener, G: ReplayGuard, L: EpochLog> NodeIngress<O, G, L> {
    /// Assembles a node. The window must match what the guard remembers: see
    /// the two constructors of [`EpochWindow`].
    pub fn new(id: NodeId, opener: O, guard: G, log: L, window: EpochWindow) -> Self {
        let mut node = Self { id, opener, guard, log, recorded: None, window };
        node.close_epochs();
        node
    }

    /// Moves time on and destroys keys and tags of the epochs that closed.
    ///
    /// [`accept`](Self::accept) and [`install_key`](Self::install_key) do it too,
    /// but a node that does neither must call this at least once per epoch, or
    /// expired keys stay in memory.
    pub fn advance_to(&mut self, now: UnixTime) {
        self.window.advance_to(now);
        self.close_epochs();
    }

    fn close_epochs(&mut self) {
        // Keys first: an old key without its tags would allow replays.
        self.opener.forget_before(self.window.oldest());
        self.guard.forget_before(self.window.oldest());
    }

    /// Admits or discards the bytes of one frame, received at `now`. `rng` writes
    /// the filler of forwarded frames and of those for a client.
    ///
    /// # Errors
    ///
    /// [`Discarded`]: the caller drops the frame and stays silent.
    pub fn accept(
        &mut self,
        now: UnixTime,
        bytes: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Admitted, Discarded> {
        self.advance_to(now);

        let frame = Frame::parse(bytes)?;
        if frame.kind != Kind::Mix {
            return Err(DiscardReason::WrongKind.into());
        }
        if frame.dest != self.id.as_bytes() {
            return Err(DiscardReason::NotForThisNode.into());
        }
        if !self.window.accepts(frame.epoch) {
            return Err(DiscardReason::OutsideWindow.into());
        }
        let opened = self.opener.open_header(&frame)?;
        self.record_open_epochs()?;
        let instructions = opened.accept(&mut self.guard)?;

        Ok(match self.opener.open_payload(instructions, &frame)? {
            Action::Forward(relay) => Admitted::Forward(relay.into_forward(frame.epoch, rng)),
            Action::Deliver(plaintext) => {
                Admitted::Deliver(Delivery::new(frame.epoch, Request::from_plaintext(plaintext)))
            }
            Action::DeliverToClient { session, surb_id, payload } => {
                let wire = frame_for_client(frame.epoch, surb_id, &payload, rng);
                Admitted::DeliverToClient { session, wire }
            }
        })
    }

    /// Writes to disk once per epoch, and only for an authentic frame.
    fn record_open_epochs(&mut self) -> Result<(), EpochLogUnavailable> {
        let newest = Some(self.window.newest());
        if self.recorded < newest {
            self.log.record_opened(self.window.newest())?;
            self.recorded = newest;
        }
        Ok(())
    }

    /// The replay guard, for metrics.
    pub const fn replay_guard(&self) -> &G {
        &self.guard
    }
}

impl<O: EpochKeys, G: ReplayGuard, L: EpochLog> NodeIngress<O, G, L> {
    /// Adds the private key of an epoch, received at `now`, while the node runs.
    ///
    /// Time moves on first, as in [`accept`](Self::accept): keys and tags of the
    /// epochs that closed are destroyed even if this key is refused. Those of the
    /// open epochs stay, and nothing is written to the epoch log.
    ///
    /// # Errors
    ///
    /// [`KeyRefused`], also for every epoch before the oldest of the window.
    pub fn install_key(
        &mut self,
        now: UnixTime,
        epoch: Epoch,
        key: O::PrivateKey,
    ) -> Result<(), KeyRefused> {
        self.advance_to(now);
        if epoch < self.window.oldest() {
            return Err(KeyRefused::EpochForgotten);
        }
        self.opener.install_key(epoch, key)
    }
}
