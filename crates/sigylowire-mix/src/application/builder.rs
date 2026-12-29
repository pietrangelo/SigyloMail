use std::fmt;

use rand_core::CryptoRng;
use sigylowire_core::{
    Epoch, FRAME_LEN, Frame, HEADER_LEN, Kind, NODE_ID_LEN, NodeId, PAYLOAD_LEN, PREFIX_LEN,
    Plaintext, Request, Response, SURB_ID_LEN, SURB_KEY_LEN, SessionId, Surb, SurbId,
};
use zeroize::Zeroizing;

use super::{
    key_schedule::{LayerContext, derive_keys, derive_response_key},
    ports::{LayerSuite, SuiteFailure},
};
use crate::core::{
    layer::{Layer, header_field},
    payload::with_check,
    reply::PendingReply,
    route::{Hop, Route},
    routing::Routing,
    secrets::{PayloadKey, Prk},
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

/// A frame ready to leave the client, or the mailbox that answers it. Its `Debug`
/// hides the first hop.
pub struct OutgoingFrame {
    /// The mix that must open it first.
    pub first_hop: NodeId,
    /// What to send.
    pub wire: Box<[u8; FRAME_LEN]>,
}

impl OutgoingFrame {
    fn new(
        epoch: Epoch,
        first_hop: NodeId,
        header: &[u8; HEADER_LEN],
        payload: &Plaintext<PAYLOAD_LEN>,
    ) -> Self {
        let wire = Frame {
            kind: Kind::Mix,
            epoch,
            dest: first_hop.as_bytes(),
            header,
            payload: payload.as_bytes(),
        }
        .to_bytes();
        Self { first_hop, wire }
    }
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

    /// Builds a frame that carries `request` along `route`, in the epoch of its
    /// reply block (SW-021), whatever the time is now.
    ///
    /// It consumes the request, whose reply block serves for one reply. To ask
    /// again, build another request with another reply block (SW-088). The four
    /// draws of 64 bytes from `rng` serve the edge first, then the third, second
    /// and first mix.
    ///
    /// ```
    /// use rand_core::CryptoRng;
    /// use sigylowire_core::Request;
    /// use sigylowire_mix::{FrameBuilder, LayerSuite, Route};
    /// fn send<S: LayerSuite>(
    ///     builder: &FrameBuilder<S>,
    ///     route: &Route<S::PublicKey>,
    ///     request: Request,
    ///     rng: &mut impl CryptoRng,
    /// ) {
    ///     let _ = builder.wrap(route, request, rng);
    /// }
    /// ```
    ///
    /// ```compile_fail,E0382
    /// use rand_core::CryptoRng;
    /// use sigylowire_core::Request;
    /// use sigylowire_mix::{FrameBuilder, LayerSuite, Route};
    /// fn send<S: LayerSuite>(
    ///     builder: &FrameBuilder<S>,
    ///     route: &Route<S::PublicKey>,
    ///     request: Request,
    ///     rng: &mut impl CryptoRng,
    /// ) {
    ///     let _ = builder.wrap(route, request, rng);
    ///     let _ = builder.wrap(route, request, rng);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: there is no frame to send, and the request is gone.
    pub fn wrap(
        &self,
        route: &Route<S::PublicKey>,
        request: Request,
        rng: &mut impl CryptoRng,
    ) -> Result<OutgoingFrame, SuiteFailure> {
        let epoch = request.epoch();
        let (header, keys) = self.header(epoch, route, Routing::DeliverToMailbox, rng)?;
        let mut payload = with_check(request.as_bytes());
        for key in keys.iter().rev() {
            self.suite.encrypt(key, payload.as_mut_bytes())?;
        }
        Ok(OutgoingFrame::new(epoch, route.mixes()[0].id, &header, &payload))
    }

    /// Prepares the way back along `route`, whose edge is the gateway that holds
    /// `session`. The first part goes into the request, the second into
    /// [`PendingReplies`](crate::PendingReplies) before the request is sent.
    ///
    /// `epoch` is that of sending, [`Epoch::for_sending`]: [`wrap`](Self::wrap)
    /// gives it to the request's frame too (SW-021). `wrap` does not look at the
    /// clock: if clients switch to the next epoch before the request is sent, the
    /// caller must build a new reply block and a new request, or it breaks SW-021.
    ///
    /// The draws from `rng` are, in this order: 16 bytes for the identifier, 32 for
    /// the key, then four times 64 as in `wrap`.
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: there is no reply block, and no request to send.
    pub fn surb(
        &self,
        epoch: Epoch,
        route: &Route<S::PublicKey>,
        session: SessionId,
        rng: &mut impl CryptoRng,
    ) -> Result<(Surb, PendingReply), SuiteFailure> {
        let mut identifier = [0; SURB_ID_LEN];
        rng.fill_bytes(&mut identifier);
        let surb_id = SurbId::new(identifier);
        let mut key = Plaintext::zeroed();
        rng.fill_bytes(key.as_mut_bytes());

        let delivery = Routing::DeliverToClient { session, surb_id };
        let (header, layers) = self.header(epoch, route, delivery, rng)?;
        let pending = PendingReply { surb_id, epoch, layers, key: prk_of(&key) };
        Ok((Surb { epoch, first_hop: route.mixes()[0].id, header, key }, pending))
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
    pub fn respond(&self, surb: Surb, response: &Response) -> Result<OutgoingFrame, SuiteFailure> {
        let key = derive_response_key(&self.suite, &prk_of(&surb.key))?;
        let mut payload = with_check(response.as_bytes());
        self.suite.encrypt(&key, payload.as_mut_bytes())?;
        Ok(OutgoingFrame::new(surb.epoch, surb.first_hop, &surb.header, &payload))
    }

    /// The header of a whole route, and the payload key of each of its nodes in the
    /// order in which they open the frame. `delivery` is what the edge is told.
    fn header(
        &self,
        epoch: Epoch,
        route: &Route<S::PublicKey>,
        delivery: Routing,
        rng: &mut impl CryptoRng,
    ) -> Result<(Box<[u8; HEADER_LEN]>, [PayloadKey; 4]), SuiteFailure> {
        let prefix = prefix_of(epoch);
        let [first, second, third, edge] = route.hops(delivery);
        // Every layer seals those after it, so the last one comes first.
        let (layers, edge_key) = self.layer(prefix, &edge, &[], rng)?;
        let (layers, third_key) = self.layer(prefix, &third, &layers, rng)?;
        let (layers, second_key) = self.layer(prefix, &second, &layers, rng)?;
        let (layers, first_key) = self.layer(prefix, &first, &layers, rng)?;
        Ok((header_field(&layers), [first_key, second_key, third_key, edge_key]))
    }

    /// The layer of `hop` around `next_layers`, and its payload key.
    fn layer(
        &self,
        prefix: [u8; PREFIX_LEN],
        hop: &Hop<'_, S::PublicKey>,
        next_layers: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<(Vec<u8>, PayloadKey), SuiteFailure> {
        let (ciphertext, secret) = self.suite.encapsulate(hop.key, rng);
        let context =
            LayerContext { prefix, node: hop.id, position: hop.position, ciphertext: &ciphertext };
        let keys = derive_keys(&self.suite, &secret, &context)?;

        let mut body = [hop.routing.to_bytes().as_slice(), next_layers].concat();
        let mac = self.suite.seal(&keys.header, &context.associated_data(), &mut body);
        let layer = Layer { ciphertext: &ciphertext, sealed: &body, mac: &mac }.to_vec();
        Ok((layer, keys.payload))
    }
}

/// The key inside a reply block, as the key derivation takes it.
fn prk_of(surb_key: &Plaintext<SURB_KEY_LEN>) -> Prk {
    Prk::new(Zeroizing::new(*surb_key.as_bytes()))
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
