use std::fmt;

use sigylowire_core::{HopDelay, NODE_ID_LEN, NodeId};

use super::{layer::ROUTING_LEN, position::HopPosition};

const FORWARD: u8 = 1;
const DELIVER_TO_MAILBOX: u8 = 2;

/// What a layer tells the node that opens it:
/// `command (1) | zero (3) | delay in ms (4) | next node (32)`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Routing {
    /// Hold the frame, then pass it on. Only for a mix.
    Forward {
        /// Where it goes.
        next: NodeId,
        /// How long to hold it first.
        delay: HopDelay,
    },
    /// Hand the request to the mailbox. Only for the edge.
    DeliverToMailbox,
}

impl Routing {
    /// The only valid encoding.
    pub(crate) fn to_bytes(self) -> [u8; ROUTING_LEN] {
        let (command, delay, next) = match self {
            Self::Forward { next, delay } => {
                // The low 4 bytes hold every `HopDelay`.
                let [.., a, b, c, d] = delay.get().as_millis().to_be_bytes();
                (FORWARD, [a, b, c, d], *next.as_bytes())
            }
            Self::DeliverToMailbox => (DELIVER_TO_MAILBOX, [0; 4], [0; NODE_ID_LEN]),
        };
        let fields = [command, 0, 0, 0].into_iter().chain(delay).chain(next);
        let mut bytes = [0; ROUTING_LEN];
        for (slot, byte) in bytes.iter_mut().zip(fields) {
            *slot = byte;
        }
        bytes
    }

    /// Reads the instructions meant for `position`. `None` for whatever
    /// [`to_bytes`](Self::to_bytes) does not produce, or that a node in that
    /// position must not do.
    pub(crate) fn parse(bytes: &[u8; ROUTING_LEN], position: HopPosition) -> Option<Self> {
        if position == HopPosition::Edge {
            let deliver = Self::DeliverToMailbox;
            return (*bytes == deliver.to_bytes()).then_some(deliver);
        }
        let [FORWARD, 0, 0, 0, a, b, c, d, next @ ..] = bytes else {
            return None;
        };
        let delay = HopDelay::from_millis(u32::from_be_bytes([*a, *b, *c, *d]))?;
        Some(Self::Forward { next: NodeId::new(*next), delay })
    }
}

impl fmt::Debug for Routing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Routing(<redacted>)")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const NEXT: NodeId = NodeId::new([0xab; 32]);
    const MIXES: [HopPosition; 3] = [HopPosition::First, HopPosition::Second, HopPosition::Third];

    fn encoded(command: u8, millis: u32, next: [u8; 32]) -> [u8; ROUTING_LEN] {
        let mut bytes = [0; ROUTING_LEN];
        bytes[0] = command;
        bytes[4..8].copy_from_slice(&millis.to_be_bytes());
        bytes[8..].copy_from_slice(&next);
        bytes
    }

    fn forward(millis: u32) -> Routing {
        Routing::Forward { next: NEXT, delay: HopDelay::from_millis(millis).unwrap() }
    }

    /// The table of section 6.2, byte by byte.
    #[test]
    fn instructions_have_the_layout_of_the_specification() {
        assert_eq!(forward(0x0001_0203).to_bytes(), encoded(1, 0x0001_0203, [0xab; 32]));
        assert_eq!(Routing::DeliverToMailbox.to_bytes(), encoded(2, 0, [0; 32]));
    }

    /// SW-044: the longest delay is still good.
    #[test]
    fn instructions_survive_a_round_trip() {
        for position in MIXES {
            for millis in [0, 1, 250, 599_999, 600_000] {
                let routing = forward(millis);
                assert_eq!(Routing::parse(&routing.to_bytes(), position), Some(routing));
            }
        }
        let deliver = Routing::DeliverToMailbox;
        assert_eq!(Routing::parse(&deliver.to_bytes(), HopPosition::Edge), Some(deliver));
    }

    #[test]
    fn debug_output_never_shows_the_next_node() {
        assert_eq!(format!("{:?}", forward(250)), "Routing(<redacted>)");
        assert_eq!(format!("{:?}", Routing::DeliverToMailbox), "Routing(<redacted>)");
    }

    mod adversary {
        use super::*;

        /// SW-044, one millisecond beyond the maximum and far beyond.
        #[test]
        fn a_delay_beyond_the_maximum_is_refused() {
            for position in MIXES {
                assert!(Routing::parse(&encoded(1, 600_000, [0xab; 32]), position).is_some());
                for millis in [600_001, 1 << 24, u32::MAX] {
                    assert_eq!(Routing::parse(&encoded(1, millis, [0xab; 32]), position), None);
                }
            }
        }

        #[test]
        fn a_reserved_byte_that_is_not_zero_is_refused() {
            for (command, next, position) in [
                (1, [0xab; 32], HopPosition::First),
                (1, [0xab; 32], HopPosition::Second),
                (1, [0xab; 32], HopPosition::Third),
                (2, [0; 32], HopPosition::Edge),
            ] {
                let genuine = encoded(command, 0, next);
                assert!(Routing::parse(&genuine, position).is_some());
                for offset in 1..4 {
                    for value in 1..=u8::MAX {
                        let mut bytes = genuine;
                        bytes[offset] = value;
                        assert_eq!(Routing::parse(&bytes, position), None);
                    }
                }
            }
        }

        /// The edge neither waits nor has a next node: a value there would be a
        /// mark that travels with an authentic layer.
        #[test]
        fn a_delivery_with_a_delay_or_a_next_node_is_refused() {
            let genuine = encoded(2, 0, [0; 32]);
            assert!(Routing::parse(&genuine, HopPosition::Edge).is_some());
            for offset in 4..ROUTING_LEN {
                for bit in 0..8 {
                    let mut bytes = genuine;
                    bytes[offset] = 1 << bit;
                    assert_eq!(Routing::parse(&bytes, HopPosition::Edge), None);
                }
            }
        }

        /// Command 3 delivers a reply to a client. It exists in the
        /// specification, not here: refused at every position.
        #[test]
        fn only_the_command_of_the_position_is_accepted() {
            for position in HopPosition::ALL {
                let next = if position == HopPosition::Edge { [0; 32] } else { [0xab; 32] };
                let accepted: Vec<_> = (0..=u8::MAX)
                    .filter(|command| {
                        Routing::parse(&encoded(*command, 0, next), position).is_some()
                    })
                    .collect();
                let expected = if position == HopPosition::Edge { 2 } else { 1 };
                assert_eq!(accepted, [expected]);
            }
            // The other way round, each command with its own well-formed fields.
            assert_eq!(Routing::parse(&encoded(1, 0, [0xab; 32]), HopPosition::Edge), None);
            for position in MIXES {
                assert_eq!(Routing::parse(&encoded(2, 0, [0; 32]), position), None);
            }
        }
    }
}
