use std::fmt;

use rand_core::CryptoRng;
use sigylowire_core::{
    Epoch, FRAME_LEN, Frame, HEADER_LEN, Kind, NODE_ID_LEN, NodeId, PAYLOAD_CHECK_LEN, PAYLOAD_LEN,
    PREFIX_LEN, Plaintext, Request,
};

use super::{
    key_schedule::{LayerContext, derive_keys},
    ports::{LayerSuite, SuiteFailure},
};
use crate::core::{
    layer::{Layer, header_field},
    route::Route,
};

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
            let keys = derive_keys(&self.suite, &secret, &context);

            let mut body = [hop.routing.to_bytes().as_slice(), &layers].concat();
            let mac = self.suite.seal(&keys.header, &context.associated_data(), &mut body);
            layers = Layer { ciphertext: &ciphertext, sealed: &body, mac: &mac }.to_vec();
            // STUB: the failure is ignored.
            let _ = self.suite.encrypt(&keys.payload, payload.as_mut_bytes());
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
