use std::fmt;

use ::core::time::Duration;
use rand_core::CryptoRng;

use super::{
    epoch::Epoch,
    frame::{Frame, Kind},
    layout::{
        FRAME_LEN, HEADER_LAYER_LEN, HEADER_LEN, MAX_HOP_DELAY_MS, MAX_HOPS, NODE_ID_LEN,
        PAYLOAD_LEN, REQUEST_LEN,
    },
    plaintext::Plaintext,
    surb::{SessionId, SurbId},
};

/// What the routing header asks a node to do.
pub enum Action {
    /// Pass the frame on.
    Forward(Relay),
    /// This node is the destination: the payload without its check zeros.
    Deliver(Plaintext<REQUEST_LEN>),
    /// This node is the gateway of the client that waits for this reply.
    DeliverToClient {
        /// The connection of the client.
        session: SessionId,
        /// What tells the client which reply this is.
        surb_id: SurbId,
        /// The payload without this hop's layer, NOT checked: the zeros are still
        /// encrypted, and only the client can look for them.
        payload: Box<[u8; PAYLOAD_LEN]>,
    },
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
/// [`FrameOpener`](crate::FrameOpener) can address it to the wrong node or leave old filler in it.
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

/// The frame by which a gateway passes a reply on to its client, section 6.5.
/// Only the identifier and the payload mean something to the client.
pub(crate) fn frame_for_client(
    epoch: Epoch,
    surb_id: SurbId,
    payload: &[u8; PAYLOAD_LEN],
    rng: &mut impl CryptoRng,
) -> Box<[u8; FRAME_LEN]> {
    let mut dest = [0; NODE_ID_LEN];
    for (slot, byte) in dest.iter_mut().zip(surb_id.as_bytes()) {
        *slot = *byte;
    }
    let mut header = Box::new([0; HEADER_LEN]);
    rng.fill_bytes(header.as_mut_slice());
    Frame { kind: Kind::Deliver, epoch, dest: &dest, header: &header, payload }.to_bytes()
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_forwarding_hop_has_one_to_three_layers_left() {
        let valid: Vec<_> = (0..6).filter(|n| HopsLeft::new(*n).is_some()).collect();
        assert_eq!(valid, [1, 2, 3]);
    }

    /// SW-044.
    #[test]
    fn a_hop_delay_never_exceeds_the_maximum() {
        assert_eq!(HopDelay::from_millis(600_000).unwrap().get(), Duration::from_secs(600));
        assert_eq!(HopDelay::from_millis(600_001), None);
    }
}
