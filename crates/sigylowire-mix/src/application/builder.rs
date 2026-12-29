use std::fmt;

use rand_core::CryptoRng;
use sigylowire_core::{
    Epoch, FRAME_LEN, Frame, HEADER_LEN, Kind, NODE_ID_LEN, NodeId, PAYLOAD_CHECK_LEN, PAYLOAD_LEN,
    PREFIX_LEN, Plaintext, Request, Response, SessionId, Surb,
};

use super::{
    key_schedule::{LayerContext, derive_keys},
    ports::{LayerSuite, SuiteFailure},
};
use crate::core::{
    layer::{Layer, header_field},
    reply::PendingReply,
    route::Route,
};

/// Wraps requests in the four layers of their route, prepares the way back, and
/// sends replies along it.
///
/// A reply block serves for one reply:
///
/// ```
/// use sigylowire_core::{Response, Surb};
/// use sigylowire_mix::{FrameBuilder, LayerSuite};
/// fn answer<S: LayerSuite>(builder: &FrameBuilder<S>, surb: Surb, response: &Response) {
///     let _ = builder.respond(surb, response);
/// }
/// ```
///
/// ```compile_fail,E0382
/// use sigylowire_core::{Response, Surb};
/// use sigylowire_mix::{FrameBuilder, LayerSuite};
/// fn answer<S: LayerSuite>(builder: &FrameBuilder<S>, surb: Surb, response: &Response) {
///     let _ = builder.respond(surb, response);
///     let _ = builder.respond(surb, response);
/// }
/// ```
#[derive(Debug)]
pub struct FrameBuilder<S> {
    suite: S,
}

/// A frame ready to leave the client, or the mailbox that answers it. Its `Debug` hides the first hop.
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
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: there is no frame to send.
    pub fn wrap(
        &self,
        epoch: Epoch,
        route: &Route<S::PublicKey>,
        request: &Request,
        rng: &mut impl CryptoRng,
    ) -> Result<OutgoingFrame, SuiteFailure> {
        let prefix = prefix_of(epoch);
        let mut layers = Vec::new();
        let mut payload = checked_payload(request);
        for hop in route.hops().into_iter().rev() {
            let (ciphertext, secret) = self.suite.encapsulate(hop.key, rng);
            let context = LayerContext {
                prefix,
                node: hop.id,
                position: hop.position,
                ciphertext: &ciphertext,
            };
            let keys = derive_keys(&self.suite, &secret, &context)?;

            let mut body = [hop.routing.to_bytes().as_slice(), &layers].concat();
            let mac = self.suite.seal(&keys.header, &context.associated_data(), &mut body);
            layers = Layer { ciphertext: &ciphertext, sealed: &body, mac: &mac }.to_vec();
            self.suite.encrypt(&keys.payload, payload.as_mut_bytes())?;
        }

        let first_hop = route.mixes()[0].id;
        let wire = Frame {
            kind: Kind::Mix,
            epoch,
            dest: first_hop.as_bytes(),
            header: &header_field(&layers),
            payload: payload.as_bytes(),
        }
        .to_bytes();
        Ok(OutgoingFrame { first_hop, wire })
    }

    /// Prepares the way back along `route`, whose edge is the gateway that holds
    /// `session`. The first part goes into the request, the second into
    /// [`PendingReplies`](crate::PendingReplies) before the request is sent.
    ///
    /// `epoch` must be that of the request's frame, or the mailbox does nothing
    /// (SW-047). The draws from `rng` are, in this order: 16 bytes for the
    /// identifier, 32 for the key, then four times 64 as in [`wrap`](Self::wrap).
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: there is no reply block, and no request to send.
    pub fn surb(
        &self,
        _epoch: Epoch,
        _route: &Route<S::PublicKey>,
        _session: SessionId,
        _rng: &mut impl CryptoRng,
    ) -> Result<(Surb, PendingReply), SuiteFailure> {
        // STUB
        Err(SuiteFailure)
    }

    /// Builds the frame that carries `response` back, and consumes the reply block.
    ///
    /// The epoch of the frame is that of the reply block, whatever the time is
    /// now. The caller must have checked that the first hop is a mix of the first
    /// layer in that epoch (SW-047): from here it cannot be seen.
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: there is no frame to send, and the reply block is gone.
    pub fn respond(
        &self,
        _surb: Surb,
        _response: &Response,
    ) -> Result<OutgoingFrame, SuiteFailure> {
        // STUB
        Err(SuiteFailure)
    }
}

/// The first bytes of every frame that travels between nodes during `epoch`.
fn prefix_of(epoch: Epoch) -> [u8; PREFIX_LEN] {
    // The other fields come after the prefix and do not change it.
    Frame {
        kind: Kind::Mix,
        epoch,
        dest: &[0; NODE_ID_LEN],
        header: &[0; HEADER_LEN],
        payload: &[0; PAYLOAD_LEN],
    }
    .prefix()
}

/// `request` behind the zeros by which the edge recognises an untouched payload.
fn checked_payload(request: &Request) -> Plaintext<PAYLOAD_LEN> {
    let mut payload = Plaintext::zeroed();
    let (_check, cell) = payload.as_mut_bytes().split_at_mut(PAYLOAD_CHECK_LEN);
    // Cannot panic: a payload is the check and then exactly one request.
    cell.copy_from_slice(request.as_bytes());
    payload
}
