use sigylowire_core::{HopsLeft, MAX_HOPS};

/// Where a node sits on the way of a request or of a reply.
///
/// The topology fixes it, so it is no secret. It enters every key derivation: a
/// layer built for another position does not authenticate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HopPosition {
    /// The first mix, which receives requests from a gateway and replies from a
    /// mailbox.
    First = 1,
    /// The second mix.
    Second = 2,
    /// The third mix, the last one that forwards.
    Third = 3,
    /// The last node. It delivers and never forwards: a request to its mailbox, a
    /// reply to its client.
    Edge = 4,
}

impl HopPosition {
    /// Every position, in the order in which a frame meets them.
    pub const ALL: [Self; 4] = [Self::First, Self::Second, Self::Third, Self::Edge];

    /// The position counted from 1, as it enters the key derivation.
    #[must_use]
    pub const fn index(self) -> u8 {
        self as u8
    }

    /// Header layers still closed after this node: 3, 2, 1, or `None` at the edge.
    #[must_use]
    pub const fn hops_left(self) -> Option<HopsLeft> {
        HopsLeft::new(self.layers_after())
    }

    /// The same number as a plain count, 0 at the edge.
    pub(crate) const fn layers_after(self) -> usize {
        MAX_HOPS.saturating_sub(self as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_are_numbered_from_one_in_the_order_of_the_route() {
        assert_eq!(HopPosition::ALL.map(HopPosition::index), [1, 2, 3, 4]);
    }

    #[test]
    fn each_mix_leaves_one_layer_less_and_the_edge_none() {
        let left = [HopsLeft::new(3), HopsLeft::new(2), HopsLeft::new(1), None];
        assert_eq!(HopPosition::ALL.map(HopPosition::hops_left), left);
    }
}
