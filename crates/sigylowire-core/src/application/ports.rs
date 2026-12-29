use thiserror::Error;

use crate::core::{Action, Epoch, Frame, ReplayError, ReplayTag};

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
///   and the gateway of a client cannot check the payload, so they do not have to.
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

/// Port: a [`FrameOpener`] that receives the private keys of coming epochs while
/// it runs.
pub trait EpochKeys: FrameOpener {
    /// Key of a node for one epoch. It must wipe itself on drop.
    type PrivateKey;

    /// Adds the private key for the frames of `epoch`.
    ///
    /// # Errors
    ///
    /// [`KeyRefused`]: whatever was installed before stays as it was.
    fn install_key(&mut self, epoch: Epoch, key: Self::PrivateKey) -> Result<(), KeyRefused>;
}

/// Why a private key was not installed. The key is dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum KeyRefused {
    /// The epoch is over: a key back in memory would open its replays.
    #[error("the epoch is already forgotten")]
    EpochForgotten,
    /// One key per epoch: replacing it would lose the frames on their way.
    #[error("the epoch already has a key")]
    AlreadyInstalled,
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

/// Port: remembers which frames were admitted.
///
/// Implementations fail closed: a tag they cannot remember is an error. They
/// never drop a tag of an open epoch to make room, and a durable one reports
/// success only once the tag would survive a restart.
pub trait ReplayGuard {
    /// Checks and records a tag in one step. `Ok` means it is new.
    ///
    /// # Errors
    ///
    /// See [`ReplayError`].
    fn register(&mut self, epoch: Epoch, tag: ReplayTag) -> Result<(), ReplayError>;

    /// Closes, for good, every epoch before `oldest`. [`NodeIngress`] calls it
    /// after the keys of those epochs are gone.
    ///
    /// [`NodeIngress`]: crate::NodeIngress
    fn forget_before(&mut self, oldest: Epoch);
}

/// Port: remembers on disk the last epoch a node opened, across restarts.
pub trait EpochLog {
    /// Records that every epoch up to `newest` has been open. Success means that
    /// it would survive a crash.
    ///
    /// # Errors
    ///
    /// [`EpochLogUnavailable`]: no frame is accepted until it works again.
    fn record_opened(&mut self, newest: Epoch) -> Result<(), EpochLogUnavailable>;
}

/// The epoch log could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("epoch log unavailable")]
pub struct EpochLogUnavailable;
