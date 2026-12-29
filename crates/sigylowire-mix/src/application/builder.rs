use std::fmt;

use rand_core::CryptoRng;
use sigylowire_core::{Epoch, FRAME_LEN, NodeId, Request};

use super::ports::LayerSuite;
use crate::core::route::Route;

/// Wraps requests in the four layers of their route.
#[derive(Debug)]
pub struct FrameBuilder<S> {
    suite: S,
}

/// A frame ready to leave the client. Its `Debug` hides the first hop.
pub struct OutgoingFrame {
    /// The mix that must open it first.
    pub first_hop: NodeId,
    /// What to send.
    pub wire: Box<[u8; FRAME_LEN]>,
}

impl fmt::Debug for OutgoingFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OutgoingFrame(<redacted>)")
    }
}

impl<S: LayerSuite> FrameBuilder<S> {
    /// A builder that uses this suite.
    #[must_use]
    pub const fn new(suite: S) -> Self {
        Self { suite }
    }

    /// Builds a frame that carries `request` along `route` during `epoch`.
    ///
    /// Every call encapsulates again for every node: to send the same request
    /// again, call it again. The four draws of 64 bytes from `rng` serve the
    /// edge first, then the third, second and first mix.
    pub fn wrap(
        &self,
        _epoch: Epoch,
        route: &Route<S::PublicKey>,
        _request: &Request,
        _rng: &mut impl CryptoRng,
    ) -> OutgoingFrame {
        OutgoingFrame { first_hop: route.mixes()[0].id, wire: Box::new([0; FRAME_LEN]) } // STUB
    }
}
