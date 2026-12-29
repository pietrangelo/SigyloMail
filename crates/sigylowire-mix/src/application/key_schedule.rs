use sigylowire_core::{NodeId, PREFIX_LEN, REPLAY_TAG_LEN, ReplayTag};
use zeroize::Zeroizing;

use super::ports::KeyDerivation;
use crate::core::{
    layer::KEM_CIPHERTEXT_LEN,
    position::HopPosition,
    secrets::{HeaderKeys, LayerSecret, PayloadKey},
};

/// What the keys of a layer are bound to, besides its secret. If any of it
/// differs between sender and node, the layer does not authenticate.
pub(crate) struct LayerContext<'a> {
    /// First bytes of the frame, epoch included.
    pub(crate) prefix: [u8; PREFIX_LEN],
    /// The node that opens the layer.
    pub(crate) node: NodeId,
    /// Its position on the route.
    pub(crate) position: HopPosition,
    /// The ciphertext that carries the secret.
    pub(crate) ciphertext: &'a [u8; KEM_CIPHERTEXT_LEN],
}

/// Everything that one layer's secret yields, as in section 6.2 of RFC 0001.
pub(crate) struct LayerKeys {
    /// They open the header layer.
    pub(crate) header: HeaderKeys,
    /// It opens the payload layer.
    pub(crate) payload: PayloadKey,
    /// It tells a new frame from a replay.
    pub(crate) replay_tag: ReplayTag,
}

/// Derives the keys of a layer. Labels exist only here.
pub(crate) fn derive_keys(
    _kdf: &impl KeyDerivation,
    _secret: &LayerSecret,
    _context: &LayerContext<'_>,
) -> LayerKeys {
    // STUB
    LayerKeys {
        header: HeaderKeys::new(Zeroizing::new([0; 32]), Zeroizing::new([0; 32])),
        payload: PayloadKey::new(Zeroizing::new([0; 192])),
        replay_tag: ReplayTag::new([0; REPLAY_TAG_LEN]),
    }
}
