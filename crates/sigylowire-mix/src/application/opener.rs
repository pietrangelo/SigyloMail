use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt,
};

use sigylowire_core::{
    Action, AuthenticationFailed, Epoch, Frame, FrameOpener, HEADER_LEN, NodeId, Opened,
    PAYLOAD_CHECK_LEN, PAYLOAD_LEN, Plaintext, REQUEST_LEN, Relay,
};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use super::{
    key_schedule::{LayerContext, derive_keys},
    ports::{HybridKem, LayerSuite},
};
use crate::core::{
    layer::{Layer, header_field},
    position::HopPosition,
    routing::Routing,
    secrets::PayloadKey,
};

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
    pub fn install_key(&mut self, epoch: Epoch, key: S::PrivateKey) -> Result<(), KeyRefused> {
        if epoch < self.oldest {
            return Err(KeyRefused::EpochForgotten);
        }
        let Entry::Vacant(vacant) = self.keys.entry(epoch) else {
            return Err(KeyRefused::AlreadyInstalled);
        };
        vacant.insert(key);
        Ok(())
    }
}

impl<S: HybridKem> fmt::Debug for LayerOpener<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LayerOpener(<redacted>)")
    }
}

/// What an authentic layer yields. The payload key is wiped on drop, and `Debug`
/// shows nothing.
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
        frame: &Frame<'_>,
    ) -> Result<Opened<LayerInstructions>, AuthenticationFailed> {
        let key = self.keys.get(&frame.epoch).ok_or(AuthenticationFailed)?;
        let layer = Layer::split(frame.header, self.position).ok_or(AuthenticationFailed)?;
        let secret = self.suite.decapsulate(key, layer.ciphertext)?;
        let context = LayerContext {
            prefix: frame.prefix(),
            node: self.id,
            position: self.position,
            ciphertext: layer.ciphertext,
        };
        let keys = derive_keys(&self.suite, &secret, &context);

        let mut body = Zeroizing::new(layer.sealed.to_vec());
        self.suite.open(&keys.header, &context.associated_data(), &mut body, layer.mac)?;
        let (routing, next_layers) = body.split_first_chunk().ok_or(AuthenticationFailed)?;
        let instructions = LayerInstructions {
            routing: Routing::parse(routing, self.position).ok_or(AuthenticationFailed)?,
            next_layers: header_field(next_layers),
            payload_key: keys.payload,
        };
        Ok(Opened::new(frame.epoch, keys.replay_tag, instructions))
    }

    fn open_payload(
        &self,
        instructions: LayerInstructions,
        frame: &Frame<'_>,
    ) -> Result<Action, AuthenticationFailed> {
        let mut payload = Plaintext::zeroed();
        payload.as_mut_bytes().copy_from_slice(frame.payload);
        self.suite.decrypt(&instructions.payload_key, payload.as_mut_bytes());

        match instructions.routing {
            Routing::Forward { next, delay } => Ok(Action::Forward(Relay {
                next,
                delay,
                hops_left: self.position.hops_left().ok_or(AuthenticationFailed)?,
                header: instructions.next_layers,
                payload: Box::new(*payload.as_bytes()),
            })),
            Routing::DeliverToMailbox => checked_request(&payload).map(Action::Deliver),
        }
    }

    fn forget_before(&mut self, oldest: Epoch) {
        self.oldest = self.oldest.max(oldest);
        self.keys = self.keys.split_off(&self.oldest);
    }
}

/// The request behind the zeros that open an untouched payload.
fn checked_request(
    payload: &Plaintext<PAYLOAD_LEN>,
) -> Result<Plaintext<REQUEST_LEN>, AuthenticationFailed> {
    let (check, request) = payload.as_bytes().split_at(PAYLOAD_CHECK_LEN);
    if !bool::from(check.ct_eq(&[0; PAYLOAD_CHECK_LEN])) {
        return Err(AuthenticationFailed);
    }
    let mut plaintext = Plaintext::zeroed();
    // Cannot panic: a payload is the check and then exactly one request.
    plaintext.as_mut_bytes().copy_from_slice(request);
    Ok(plaintext)
}
