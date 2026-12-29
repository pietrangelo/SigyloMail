use std::fmt;

use zeroize::Zeroizing;

/// Size of the secret that one encapsulation shares.
pub const LAYER_SECRET_LEN: usize = 32;
/// Size of the key of the wide-block payload cipher.
pub const PAYLOAD_KEY_LEN: usize = 192;

/// Declares a secret of fixed size: wiped on drop, without `Clone` or `==`, and
/// with a `Debug` that shows nothing. It lives on the heap, so that moving it
/// copies nothing. What was on the stack before `new` is out of its reach.
macro_rules! secret {
    ($(#[$doc:meta])* $name:ident, $len:expr) => {
        $(#[$doc])*
        pub struct $name(Box<Zeroizing<[u8; $len]>>);

        impl $name {
            /// Takes ownership of the bytes.
            #[must_use]
            pub fn new(bytes: Zeroizing<[u8; $len]>) -> Self {
                Self(Box::new(bytes))
            }

            /// The raw bytes, for the adapter that feeds a library.
            #[must_use]
            pub fn as_bytes(&self) -> &[u8; $len] {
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

secret!(
    /// What the sender and one node share through the KEM.
    ///
    /// Having one proves nothing: an altered ciphertext yields another secret,
    /// not an error. Only the layer's MAC tells them apart.
    LayerSecret,
    LAYER_SECRET_LEN
);
secret!(
    /// Pseudorandom key of HKDF, from which the other keys expand.
    Prk,
    32
);
secret!(
    /// Key of one layer of payload encryption.
    PayloadKey,
    PAYLOAD_KEY_LEN
);

/// The two keys of a header layer. Each pair seals exactly one header. They live
/// on the heap like the other secrets.
pub struct HeaderKeys {
    enc: Box<Zeroizing<[u8; 32]>>,
    mac: Box<Zeroizing<[u8; 32]>>,
}

impl HeaderKeys {
    /// Takes ownership of an encryption key and a MAC key.
    #[must_use]
    pub fn new(enc: Zeroizing<[u8; 32]>, mac: Zeroizing<[u8; 32]>) -> Self {
        Self { enc: Box::new(enc), mac: Box::new(mac) }
    }

    /// Key of the stream cipher.
    #[must_use]
    pub fn enc(&self) -> &[u8; 32] {
        &self.enc
    }

    /// Key of the MAC.
    #[must_use]
    pub fn mac(&self) -> &[u8; 32] {
        &self.mac
    }
}

impl fmt::Debug for HeaderKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HeaderKeys(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trappola R03.
    #[test]
    fn debug_output_never_shows_a_secret() {
        let shown = [
            format!("{:?}", LayerSecret::new(Zeroizing::new([0xab; 32]))),
            format!("{:?}", Prk::new(Zeroizing::new([0xab; 32]))),
            format!("{:?}", PayloadKey::new(Zeroizing::new([0xab; 192]))),
            format!(
                "{:?}",
                HeaderKeys::new(Zeroizing::new([0xab; 32]), Zeroizing::new([0xab; 32]))
            ),
        ];
        assert_eq!(
            shown,
            [
                "LayerSecret(<redacted>)",
                "Prk(<redacted>)",
                "PayloadKey(<redacted>)",
                "HeaderKeys(<redacted>)"
            ]
        );
    }
}
