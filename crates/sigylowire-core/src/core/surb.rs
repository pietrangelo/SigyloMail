use std::fmt;

use super::{
    epoch::Epoch,
    layout::{HEADER_LEN, NODE_ID_LEN, SESSION_ID_LEN, SURB_ID_LEN, SURB_KEY_LEN, SURB_LEN},
    plaintext::Plaintext,
    routing::NodeId,
};

/// Declares an opaque identifier. Its `Debug` shows nothing: next to a time or an
/// address, it would link a reply to a client.
macro_rules! identifier {
    ($(#[$doc:meta])* $name:ident, $len:expr) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Wraps an identifier.
            #[must_use]
            pub const fn new(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// The raw identifier.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    };
}

identifier!(
    /// A connection between a client and its gateway. Both derive it from the
    /// connection, and it ends with it.
    SessionId,
    SESSION_ID_LEN
);
identifier!(
    /// Tells a client which of its reply blocks was used, and so which keys open
    /// the reply. Random, and good for one reply.
    SurbId,
    SURB_ID_LEN
);

/// A single-use reply block (SURB): how to answer a client without knowing who
/// it is. `epoch (4) | first hop (32) | header | key (32)`, section 6.5.
///
/// Whoever answers consumes it (SW-038), so there is no `Clone`:
///
/// ```
/// use sigylowire_core::{Command, REQUEST_BODY_LEN, Request, SURB_LEN, Surb};
/// let surb = Surb::from_bytes(&[0; SURB_LEN]);
/// let request = Request::new(Command::Fetch, surb, &[0; REQUEST_BODY_LEN]);
/// ```
///
/// A second request cannot carry the same one:
///
/// ```compile_fail,E0382
/// use sigylowire_core::{Command, REQUEST_BODY_LEN, Request, SURB_LEN, Surb};
/// let surb = Surb::from_bytes(&[0; SURB_LEN]);
/// let request = Request::new(Command::Fetch, surb, &[0; REQUEST_BODY_LEN]);
/// let request = Request::new(Command::Fetch, surb, &[0; REQUEST_BODY_LEN]);
/// ```
///
/// ```compile_fail,E0599
/// use sigylowire_core::{Command, REQUEST_BODY_LEN, Request, SURB_LEN, Surb};
/// let surb = Surb::from_bytes(&[0; SURB_LEN]);
/// let request = Request::new(Command::Fetch, surb.clone(), &[0; REQUEST_BODY_LEN]);
/// ```
///
/// The key is wiped on drop, and `Debug` shows nothing.
pub struct Surb {
    /// Epoch of the frame that carries the reply. The header is bound to it.
    pub epoch: Epoch,
    /// The mix that must open the reply first. Nothing here proves that it is
    /// one: see SW-047.
    pub first_hop: NodeId,
    /// The header, already built for the whole way back.
    pub header: Box<[u8; HEADER_LEN]>,
    /// What the key of the reply is derived from.
    pub key: Plaintext<SURB_KEY_LEN>,
}

impl Surb {
    /// Reads a reply block. Any bytes are one: only the nodes of the way back
    /// can tell whether its header is authentic.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; SURB_LEN]) -> Self {
        let [e0, e1, e2, e3, rest @ ..] = bytes;
        // Nothing here can panic: the four lengths add up to `SURB_LEN`.
        let (first_hop_bytes, rest) = rest.split_at(NODE_ID_LEN);
        let (header_bytes, key_bytes) = rest.split_at(HEADER_LEN);
        let mut first_hop = [0; NODE_ID_LEN];
        first_hop.copy_from_slice(first_hop_bytes);
        let mut header = Box::new([0; HEADER_LEN]);
        header.copy_from_slice(header_bytes);
        Self {
            epoch: Epoch::new(u32::from_be_bytes([*e0, *e1, *e2, *e3])),
            first_hop: NodeId::new(first_hop),
            header,
            key: Plaintext::from_parts(&[key_bytes]),
        }
    }

    /// The encoded reply block, wiped on drop because it holds the key.
    #[must_use]
    pub fn to_bytes(&self) -> Plaintext<SURB_LEN> {
        Plaintext::from_parts(&[
            &self.epoch.get().to_be_bytes(),
            self.first_hop.as_bytes(),
            self.header.as_slice(),
            self.key.as_bytes(),
        ])
    }
}

impl fmt::Debug for Surb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Surb(<redacted>)")
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    /// 251 is prime, so a wrong offset cannot show the right bytes.
    fn bytes() -> [u8; SURB_LEN] {
        std::array::from_fn(|i| (i % 251) as u8)
    }

    /// The table of section 6.5.
    #[test]
    fn a_surb_has_the_layout_of_the_specification() {
        let bytes = bytes();
        let surb = Surb::from_bytes(&bytes);
        assert_eq!(surb.epoch, Epoch::new(0x0001_0203));
        assert_eq!(surb.first_hop.as_bytes()[..], bytes[4..36]);
        assert!(surb.header[..] == bytes[36..4_804]);
        assert!(surb.key.as_bytes()[..] == bytes[4_804..4_836]);
    }

    /// Each field on its own, so that two errors cannot cancel out.
    #[test]
    fn every_field_is_written_where_the_specification_wants_it() {
        let mut key = Plaintext::zeroed();
        key.as_mut_bytes().fill(4);
        let surb = Surb {
            epoch: Epoch::new(0x0102_0304),
            first_hop: NodeId::new([2; 32]),
            header: Box::new([3; HEADER_LEN]),
            key,
        };
        let expected = [&[1, 2, 3, 4][..], &[2; 32], &[3; HEADER_LEN], &[4; 32]].concat();
        assert!(surb.to_bytes().as_bytes()[..] == expected);
    }

    #[test]
    fn any_bytes_survive_a_round_trip() {
        for bytes in [bytes(), [0; SURB_LEN], [0xff; SURB_LEN]] {
            assert!(*Surb::from_bytes(&bytes).to_bytes().as_bytes() == bytes);
        }
    }

    /// Trap R03.
    #[test]
    fn debug_output_shows_neither_key_nor_route_nor_identifiers() {
        assert_eq!(format!("{:?}", Surb::from_bytes(&bytes())), "Surb(<redacted>)");
        assert_eq!(format!("{:?}", SessionId::new([0xab; 16])), "SessionId(<redacted>)");
        assert_eq!(format!("{:?}", SurbId::new([0xab; 16])), "SurbId(<redacted>)");
    }
}
