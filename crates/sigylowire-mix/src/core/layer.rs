use sigylowire_core::{HEADER_LAYER_LEN, HEADER_LEN};

use super::position::HopPosition;

/// Ciphertext of the hybrid KEM, X-Wing: ML-KEM-768 (1,088), X25519 (32).
pub const KEM_CIPHERTEXT_LEN: usize = 1_120;
/// Routing instructions of one hop, before encryption.
pub const ROUTING_LEN: usize = 40;
/// Whole HMAC-SHA256 of a layer. It must never be truncated.
pub const HEADER_MAC_LEN: usize = 32;

const _: () = assert!(KEM_CIPHERTEXT_LEN + ROUTING_LEN + HEADER_MAC_LEN == HEADER_LAYER_LEN);

/// The meaningful part of a header, as one node finds it:
/// `ciphertext | sealed (routing | next layers) | MAC`.
///
/// Whatever follows it in the field is filler that nobody authenticates.
pub(crate) struct Layer<'a> {
    /// KEM ciphertext, which yields every key of the layer.
    pub(crate) ciphertext: &'a [u8; KEM_CIPHERTEXT_LEN],
    /// Encrypted routing instructions, then the layers of the nodes that follow.
    pub(crate) sealed: &'a [u8],
    /// MAC over the frame's prefix, the ciphertext and `sealed`.
    pub(crate) mac: &'a [u8; HEADER_MAC_LEN],
}

impl<'a> Layer<'a> {
    /// Cuts the layer of the node at `position` out of the header field.
    ///
    /// Never `None` in practice: the field has room for the layers of every
    /// position.
    pub(crate) fn split(header: &'a [u8; HEADER_LEN], position: HopPosition) -> Option<Self> {
        let next_layers = position.layers_after().saturating_mul(HEADER_LAYER_LEN);
        let (ciphertext, rest) = header.split_first_chunk()?;
        let (sealed, rest) = rest.split_at_checked(ROUTING_LEN.saturating_add(next_layers))?;
        let (mac, _filler) = rest.split_first_chunk()?;
        Some(Self { ciphertext, sealed, mac })
    }

    /// The layer as it travels.
    pub(crate) fn to_vec(&self) -> Vec<u8> {
        [self.ciphertext, self.sealed, self.mac].concat()
    }
}

/// A header field that starts with `layers`. The rest is zero: whoever sends the
/// frame writes the filler.
pub(crate) fn header_field(layers: &[u8]) -> Box<[u8; HEADER_LEN]> {
    let mut header = Box::new([0; HEADER_LEN]);
    for (slot, byte) in header.iter_mut().zip(layers) {
        *slot = *byte;
    }
    header
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    /// Section 6.2: a layer is `(5 - j) * 1192` bytes long. The rest is filler.
    #[test]
    fn a_layer_ends_where_the_filler_of_its_position_starts() {
        // 251 is prime, so a wrong offset cannot show the right bytes.
        let header: [u8; HEADER_LEN] = std::array::from_fn(|i| (i % 251) as u8);
        for (position, end) in HopPosition::ALL.into_iter().zip([4_768, 3_576, 2_384, 1_192]) {
            let layer = Layer::split(&header, position).unwrap();
            assert!(layer.ciphertext[..] == header[..1_120]);
            assert!(layer.sealed == &header[1_120..end - 32]);
            assert!(layer.mac[..] == header[end - 32..end]);
        }
    }
}
