use sigylowire_core::{NodeId, PREFIX_LEN, ReplayTag};
use zeroize::Zeroizing;

use super::ports::KeyDerivation;
use crate::core::{
    layer::KEM_CIPHERTEXT_LEN,
    position::HopPosition,
    secrets::{HeaderKeys, LayerSecret, PayloadKey, Prk},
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

impl LayerContext<'_> {
    /// What the MAC of the layer covers besides its sealed part.
    pub(crate) fn associated_data(&self) -> [&[u8]; 2] {
        [&self.prefix, self.ciphertext]
    }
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
    kdf: &impl KeyDerivation,
    secret: &LayerSecret,
    context: &LayerContext<'_>,
) -> LayerKeys {
    let position = [context.position.index()];
    let ciphertext_digest = kdf.digest(context.ciphertext);
    let in_context = |label| -> [&[u8]; 5] {
        [label, &context.prefix, context.node.as_bytes(), &position, &ciphertext_digest]
    };

    let prk = kdf.extract(b"SigyloWire/1/layer", secret);
    let header = Prk::new(expand(kdf, &prk, &in_context(b"header")));
    LayerKeys {
        header: HeaderKeys::new(expand(kdf, &header, &[b"enc"]), expand(kdf, &header, &[b"mac"])),
        payload: PayloadKey::new(expand(kdf, &prk, &in_context(b"payload"))),
        replay_tag: ReplayTag::new(*expand(kdf, &prk, &in_context(b"replay"))),
    }
}

/// STUB: a failure becomes a key of zeros.
fn expand<const N: usize>(
    kdf: &impl KeyDerivation,
    prk: &Prk,
    info: &[&[u8]],
) -> Zeroizing<[u8; N]> {
    kdf.expand(prk, info).unwrap_or_else(|_| Zeroizing::new([0; N]))
}
