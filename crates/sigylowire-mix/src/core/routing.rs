use std::fmt;

use sigylowire_core::{HopDelay, NODE_ID_LEN, NodeId, SessionId, SurbId};

use super::{layer::ROUTING_LEN, position::HopPosition};

const FORWARD: u8 = 1;
const DELIVER_TO_MAILBOX: u8 = 2;
const DELIVER_TO_CLIENT: u8 = 3;

/// What a layer tells the node that opens it:
/// `command (1) | zero (3) | delay in ms (4) | next node (32)`. For a reply that
/// reaches its gateway, the last field is `session (16) | reply block (16)`.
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
    /// Pass the reply to a client. Only for the edge.
    DeliverToClient {
        /// The connection of the client.
        session: SessionId,
        /// What tells the client which reply this is.
        surb_id: SurbId,
    },
}

impl Routing {
    /// The only valid encoding.
    pub(crate) fn to_bytes(self) -> [u8; ROUTING_LEN] {
        let (command, delay, last) = match self {
            Self::Forward { next, delay } => {
                // The low 4 bytes hold every `HopDelay`.
                let [.., a, b, c, d] = delay.get().as_millis().to_be_bytes();
                (FORWARD, [a, b, c, d], *next.as_bytes())
            }
            Self::DeliverToMailbox => (DELIVER_TO_MAILBOX, [0; 4], [0; NODE_ID_LEN]),
            Self::DeliverToClient { session, surb_id } => {
                let identifiers = session.as_bytes().iter().chain(surb_id.as_bytes());
                (DELIVER_TO_CLIENT, [0; 4], joined(identifiers.copied()))
            }
        };
        joined([command, 0, 0, 0].into_iter().chain(delay).chain(last))
    }

    /// Reads the instructions meant for `position`. `None` for whatever
    /// [`to_bytes`](Self::to_bytes) does not produce, or that a node in that
    /// position must not do.
    pub(crate) fn parse(bytes: &[u8; ROUTING_LEN], position: HopPosition) -> Option<Self> {
        if position == HopPosition::Edge {
            return Self::parse_delivery(bytes);
        }
        let [FORWARD, 0, 0, 0, a, b, c, d, next @ ..] = bytes else {
            return None;
        };
        let delay = HopDelay::from_millis(u32::from_be_bytes([*a, *b, *c, *d]))?;
        Some(Self::Forward { next: NodeId::new(*next), delay })
    }

    fn parse_delivery(bytes: &[u8; ROUTING_LEN]) -> Option<Self> {
        let [DELIVER_TO_CLIENT, 0, 0, 0, 0, 0, 0, 0, identifiers @ ..] = bytes else {
            let deliver = Self::DeliverToMailbox;
            return (*bytes == deliver.to_bytes()).then_some(deliver);
        };
        let (session, surb_id) = identifiers.split_first_chunk()?;
        Some(Self::DeliverToClient {
            session: SessionId::new(*session),
            surb_id: SurbId::new(surb_id.try_into().ok()?),
        })
    }
}

/// The first `N` of `bytes`, then zeros if there are fewer.
fn joined<const N: usize>(bytes: impl Iterator<Item = u8>) -> [u8; N] {
    let mut array = [0; N];
    for (slot, byte) in array.iter_mut().zip(bytes) {
        *slot = byte;
    }
    array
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
    const TO_CLIENT: Routing = Routing::DeliverToClient {
        session: SessionId::new([0x5e; 16]),
        surb_id: SurbId::new([0x1d; 16]),
    };

    /// The last field of `TO_CLIENT`.
    fn session_and_surb() -> [u8; 32] {
        std::array::from_fn(|i| if i < 16 { 0x5e } else { 0x1d })
    }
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
        assert_eq!(TO_CLIENT.to_bytes(), encoded(3, 0, session_and_surb()));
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
        for deliver in [Routing::DeliverToMailbox, TO_CLIENT] {
            assert_eq!(Routing::parse(&deliver.to_bytes(), HopPosition::Edge), Some(deliver));
        }
    }

    #[test]
    fn debug_output_never_shows_the_next_node_nor_the_client() {
        assert_eq!(format!("{:?}", forward(250)), "Routing(<redacted>)");
        assert_eq!(format!("{:?}", Routing::DeliverToMailbox), "Routing(<redacted>)");
        assert_eq!(format!("{TO_CLIENT:?}"), "Routing(<redacted>)");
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
                (3, session_and_surb(), HopPosition::Edge),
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

        /// A reply for a client does not wait at the gateway either. Every value
        /// of session and reply block is good: only the gateway and the client
        /// know which ones exist.
        #[test]
        fn a_reply_with_a_delay_is_refused_and_any_identifier_is_not() {
            let genuine = encoded(3, 0, session_and_surb());
            assert!(Routing::parse(&genuine, HopPosition::Edge).is_some());
            for offset in 4..ROUTING_LEN {
                for bit in 0..8 {
                    let mut bytes = genuine;
                    bytes[offset] ^= 1 << bit;
                    let parsed = Routing::parse(&bytes, HopPosition::Edge);
                    assert_eq!(parsed.map(Routing::to_bytes), (offset >= 8).then_some(bytes));
                }
            }
        }

        /// A mix only forwards. The edge delivers, to its mailbox with an empty
        /// last field and to a client whatever that field says.
        #[test]
        fn only_the_command_of_the_position_is_accepted() {
            let accepted = |position, next| -> Vec<u8> {
                (0..=u8::MAX)
                    .filter(|command| {
                        Routing::parse(&encoded(*command, 0, next), position).is_some()
                    })
                    .collect()
            };
            for next in [[0; 32], [0xab; 32], session_and_surb()] {
                for position in MIXES {
                    assert_eq!(accepted(position, next), [1]);
                }
            }
            assert_eq!(accepted(HopPosition::Edge, [0; 32]), [2, 3]);
            assert_eq!(accepted(HopPosition::Edge, session_and_surb()), [3]);
            // The other way round, each command with its own well-formed fields.
            assert_eq!(Routing::parse(&encoded(1, 0, [0xab; 32]), HopPosition::Edge), None);
            for position in MIXES {
                assert_eq!(Routing::parse(&encoded(2, 0, [0; 32]), position), None);
                assert_eq!(Routing::parse(&encoded(3, 0, session_and_surb()), position), None);
            }
        }
    }
}
