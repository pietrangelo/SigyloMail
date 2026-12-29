use std::{collections::BTreeMap, fmt};

use sigylowire_core::{
    Action, AuthenticationFailed, Epoch, Frame, FrameOpener, HEADER_LEN, NodeId, Opened,
};
use thiserror::Error;

use super::ports::{HybridKem, LayerSuite};
use crate::core::{position::HopPosition, routing::Routing, secrets::PayloadKey};

/// Removes one node's layer from the frames addressed to it.
///
/// It holds one private key per epoch, from [`install_key`](Self::install_key)
/// until [`FrameOpener::forget_before`]. Its `Debug` shows nothing.
pub struct LayerOpener<S: HybridKem> {
    suite: S,
    id: NodeId,
    position: HopPosition,
    keys: BTreeMap<Epoch, S::PrivateKey>,
    /// First epoch that may still have a key.
    oldest: Epoch,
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

impl<S: HybridKem> LayerOpener<S> {
    /// An opener without keys: it opens nothing yet.
    #[must_use]
    pub const fn new(suite: S, id: NodeId, position: HopPosition) -> Self {
        Self { suite, id, position, keys: BTreeMap::new(), oldest: Epoch::new(0) }
    }

    /// Adds the private key for the frames of `epoch`.
    ///
    /// # Errors
    ///
    /// [`KeyRefused`]: whatever was installed before stays as it was.
    pub fn install_key(&mut self, _epoch: Epoch, _key: S::PrivateKey) -> Result<(), KeyRefused> {
        Ok(()) // STUB
    }
}

impl<S: HybridKem> fmt::Debug for LayerOpener<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LayerOpener(<redacted>)")
    }
}

/// What an authentic layer yields. It is wiped on drop and its `Debug` shows
/// nothing.
pub struct LayerInstructions {
    routing: Routing,
    /// The layers of the nodes that follow, at the start of the field.
    next_layers: Box<[u8; HEADER_LEN]>,
    payload_key: PayloadKey,
}

impl fmt::Debug for LayerInstructions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LayerInstructions(<redacted>)")
    }
}

impl<S: LayerSuite> FrameOpener for LayerOpener<S> {
    type Instructions = LayerInstructions;

    /// Fails also for an authentic layer whose instructions this node must not
    /// carry out, so that its replay tag is never registered.
    fn open_header(
        &self,
        _frame: &Frame<'_>,
    ) -> Result<Opened<LayerInstructions>, AuthenticationFailed> {
        Err(AuthenticationFailed) // STUB
    }

    fn open_payload(
        &self,
        _instructions: LayerInstructions,
        _frame: &Frame<'_>,
    ) -> Result<Action, AuthenticationFailed> {
        Err(AuthenticationFailed) // STUB
    }

    fn forget_before(&mut self, _oldest: Epoch) {} // STUB
}
