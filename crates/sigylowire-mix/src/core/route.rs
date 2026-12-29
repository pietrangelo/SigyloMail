use std::fmt;

use sigylowire_core::{HopDelay, MAX_HOP_DELAY_MS, NodeId};
use thiserror::Error;

use super::{position::HopPosition, routing::Routing};

/// A mix on the route, with its public key for the epoch of the frame.
pub struct MixHop<K> {
    /// The node.
    pub id: NodeId,
    /// Its public key.
    pub key: K,
    /// How long it holds the frame.
    pub delay: HopDelay,
}

impl<K> MixHop<K> {
    const fn hop(&self, position: HopPosition, next: NodeId) -> Hop<'_, K> {
        let routing = Routing::Forward { next, delay: self.delay };
        Hop { position, id: self.id, key: &self.key, routing }
    }
}

/// The last node, with its public key for the epoch: it hosts the mailbox of a
/// request, or is the gateway of the client that waits for a reply.
pub struct EdgeHop<K> {
    /// The node.
    pub id: NodeId,
    /// Its public key.
    pub key: K,
}

/// The way of one request or of one reply: three mixes, then an edge.
///
/// Its `Debug` shows nothing: a route is what the mixnet hides.
pub struct Route<K> {
    mixes: [MixHop<K>; 3],
    edge: EdgeHop<K>,
}

/// One node of a route, seen by whoever builds its layer.
pub(crate) struct Hop<'a, K> {
    pub(crate) position: HopPosition,
    pub(crate) id: NodeId,
    pub(crate) key: &'a K,
    /// What its layer tells it.
    pub(crate) routing: Routing,
}

/// Why some nodes do not make a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum RouteError {
    /// A node that appears twice sees two points of the same path.
    #[error("a node appears twice on the route")]
    RepeatedNode,
    /// Too slow to arrive while its epoch is still open.
    #[error("the delays add up to more than the maximum")]
    TooSlow,
}

impl<K> Route<K> {
    /// Joins the nodes, in the order in which they open the frame.
    ///
    /// # Errors
    ///
    /// [`RouteError`] if a node appears twice, or if the delays together exceed
    /// [`MAX_ROUTE_DELAY_MS`](sigylowire_core::MAX_ROUTE_DELAY_MS).
    pub fn new(mixes: [MixHop<K>; 3], edge: EdgeHop<K>) -> Result<Self, RouteError> {
        let [first, second, third] = &mixes;
        let ids = [first.id, second.id, third.id, edge.id];
        if ids.iter().enumerate().any(|(i, id)| ids.iter().take(i).any(|earlier| earlier == id)) {
            return Err(RouteError::RepeatedNode);
        }
        let total_millis: u128 = mixes.iter().map(|mix| mix.delay.get().as_millis()).sum();
        if total_millis > u128::from(MAX_HOP_DELAY_MS) {
            return Err(RouteError::TooSlow);
        }
        Ok(Self { mixes, edge })
    }

    /// Every node with its instructions, in the order in which they open the
    /// frame.
    pub(crate) fn hops(&self) -> [Hop<'_, K>; 4] {
        let ([first, second, third], edge) = (self.mixes(), self.edge());
        [
            first.hop(HopPosition::First, second.id),
            second.hop(HopPosition::Second, third.id),
            third.hop(HopPosition::Third, edge.id),
            Hop {
                position: HopPosition::Edge,
                id: edge.id,
                key: &edge.key,
                routing: Routing::DeliverToMailbox,
            },
        ]
    }

    /// The mixes, in the order in which they open the frame.
    pub(crate) const fn mixes(&self) -> &[MixHop<K>; 3] {
        &self.mixes
    }

    /// The last node.
    pub(crate) const fn edge(&self) -> &EdgeHop<K> {
        &self.edge
    }
}

impl<K> fmt::Debug for Route<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Route(<redacted>)")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn route(ids: [u8; 4], delays: [u32; 3]) -> Result<Route<()>, RouteError> {
        let [first, second, third, edge] = ids.map(|id| NodeId::new([id; 32]));
        let [a, b, c] = delays.map(|millis| HopDelay::from_millis(millis).unwrap());
        Route::new(
            [
                MixHop { id: first, key: (), delay: a },
                MixHop { id: second, key: (), delay: b },
                MixHop { id: third, key: (), delay: c },
            ],
            EdgeHop { id: edge, key: () },
        )
    }

    #[test]
    fn a_route_keeps_its_nodes_in_order() {
        let route = route([1, 2, 3, 4], [10, 20, 30]).unwrap();
        assert_eq!(route.mixes().each_ref().map(|hop| hop.id.as_bytes()[0]), [1, 2, 3]);
        assert_eq!(route.edge().id.as_bytes()[0], 4);
    }

    /// SW-084: the sum counts, not only each delay.
    #[test]
    fn delays_may_add_up_to_the_maximum_and_no_further() {
        for delays in [[540_000, 0, 0], [180_000; 3], [0, 0, 540_000]] {
            assert!(route([1, 2, 3, 4], delays).is_ok());
        }
        for delays in [
            [540_001, 0, 0],
            [540_000, 1, 0],
            [540_000, 0, 1],
            [180_000, 180_000, 180_001],
            // One hop alone may take this long: SW-044 and SW-084 differ.
            [600_000, 0, 0],
            [600_000; 3],
        ] {
            assert_eq!(route([1, 2, 3, 4], delays).unwrap_err(), RouteError::TooSlow);
        }
    }

    /// The edge counts too: every pair of the four nodes.
    #[test]
    fn a_node_cannot_appear_twice() {
        for (first, second) in [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)] {
            let mut ids = [1, 2, 3, 4];
            assert!(route(ids, [0; 3]).is_ok());
            ids[second] = ids[first];
            assert_eq!(route(ids, [0; 3]).unwrap_err(), RouteError::RepeatedNode);
        }
    }

    #[test]
    fn debug_output_never_shows_the_route() {
        assert_eq!(format!("{:?}", route([1, 2, 3, 4], [0; 3]).unwrap()), "Route(<redacted>)");
    }
}
