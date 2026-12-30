//! Keys, secrets and digests of a session, one type for each use.

use std::fmt;

use zeroize::Zeroizing;

use super::{
    codec::{join, part},
    layout::{KEM_CIPHERTEXT_LEN, KEM_FIELD_LEN, KEM_PUBLIC_LEN, KEM_SEED_LEN, PLAINTEXT_LEN},
};

/// A copy that somebody asked for by name. It is private to this crate: a session
/// makes one to work on a candidate state and leave itself unchanged (SW-121), and a
/// replier one of its keys, to have them back if the handshake fails. Outside, secrets
/// have no copies.
pub trait Duplicate {
    /// The copy.
    fn duplicate(&self) -> Self;
}

/// Declares a public value of fixed size, with the type that stores it.
macro_rules! public {
    ($(#[$attribute:meta])* $name:ident, $len:expr, $storage:ty) => {
        $(#[$attribute])*
        pub struct $name($storage);

        impl $name {
            /// Wraps the bytes. It does not judge them.
            #[must_use]
            pub fn new(bytes: [u8; $len]) -> Self {
                Self(bytes.into())
            }

            /// The raw bytes.
            #[must_use]
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }
    };
}

/// Declares a secret of fixed size: on the heap, wiped on drop, without `Clone`
/// or `==`, and with a `Debug` that shows nothing. What was on the stack before
/// `new` is out of its reach.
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

/// Declares that two values of a type are compared in constant time.
macro_rules! compared {
    ($($name:ident),*) => {
        $(impl $name {
            /// Whether the two are the same, in constant time.
            pub(crate) fn matches(&self, other: &Self) -> bool {
                ::subtle::ConstantTimeEq::ct_eq(&self.0[..], &other.0[..]).into()
            }
        })*
    };
}

pub(crate) use {compared, public, secret};

public!(
    /// X25519 public key.
    #[derive(Clone, Debug, PartialEq, Eq)]
    DhPublic,
    32,
    [u8; 32]
);
public!(
    /// `auth_hash` of RFC 0001, §7.2: covers all that the replier has verified.
    #[derive(Clone, Debug, PartialEq, Eq)]
    AuthHash,
    32,
    [u8; 32]
);
public!(
    /// `th`, the digest of the handshake.
    #[derive(Clone, Debug, PartialEq, Eq)]
    TranscriptHash,
    32,
    [u8; 32]
);
public!(
    /// `SHA-256(R_s | kem_s)`: tells two steps with the same number apart.
    #[derive(Clone, Debug, PartialEq, Eq)]
    StepDigest,
    32,
    [u8; 32]
);
public!(
    /// `fresh`, the public value that makes the keys of an envelope single-use.
    #[derive(Clone, Debug, PartialEq, Eq)]
    Fresh,
    32,
    [u8; 32]
);
public!(
    /// ML-KEM-1024 encapsulation key, not yet checked.
    #[derive(Clone, Debug, PartialEq, Eq)]
    KemPublic,
    KEM_PUBLIC_LEN,
    Box<[u8; KEM_PUBLIC_LEN]>
);
public!(
    /// ML-KEM-1024 ciphertext.
    #[derive(Clone, Debug, PartialEq, Eq)]
    KemCiphertext,
    KEM_CIPHERTEXT_LEN,
    Box<[u8; KEM_CIPHERTEXT_LEN]>
);
public!(
    /// The field `kem` of an envelope: the same in every message of a step.
    #[derive(Clone, Debug, PartialEq, Eq)]
    KemField,
    KEM_FIELD_LEN,
    Box<[u8; KEM_FIELD_LEN]>
);
public!(
    /// The whole HMAC of an envelope. No `==`: only the cipher compares it, in
    /// constant time (SW-117).
    #[derive(Clone, Debug)]
    Tag,
    32,
    [u8; 32]
);

secret!(
    /// X25519 private key, before clamping.
    DhSecret,
    32
);
secret!(
    /// Result of an X25519 agreement, never 32 zero bytes.
    DhShared,
    32
);
secret!(
    /// Result of an ML-KEM-1024 encapsulation. Having one proves nothing.
    KemShared,
    32
);
secret!(
    /// `oob_secret`: what the invitation carried out of band.
    OobSecret,
    32
);
secret!(
    /// `flow_seed`, from which the roots of the flows come.
    FlowSeed,
    32
);
secret!(
    /// `RK`, the root key.
    RootKey,
    32
);
secret!(
    /// `CK`, the key of a chain at one position.
    ChainKey,
    32
);
secret!(
    /// `mk`, from which the keys of one message come.
    MessageKey,
    32
);
secret!(
    /// `rnd`, the randomness behind `fresh`. It is never sent (SW-115).
    FreshRandom,
    32
);
secret!(
    /// `d | z` of FIPS 203: the ML-KEM private key.
    KemSeed,
    KEM_SEED_LEN
);
secret!(
    /// `ke | km`: they encrypt a single plaintext.
    EnvelopeKeys,
    64
);
secret!(
    /// What one envelope carries.
    Plaintext,
    PLAINTEXT_LEN
);

/// The secrets that a saved state holds, and so a candidate state too.
macro_rules! duplicate {
    ($($name:ident),*) => {
        $(impl Duplicate for $name {
            fn duplicate(&self) -> Self {
                Self(self.0.clone())
            }
        })*
    };
}

duplicate!(DhSecret, KemSeed, RootKey, ChainKey, MessageKey, StepDigest);

compared!(StepDigest, AuthHash);

impl KemField {
    /// The field of step 0: `IK_B | EK_B | ct_0`.
    pub fn of_handshake(
        identity: &DhPublic,
        ephemeral: &DhPublic,
        ciphertext: &KemCiphertext,
    ) -> Self {
        Self(join(&[identity.as_bytes(), ephemeral.as_bytes(), ciphertext.as_bytes()]))
    }

    /// The field of an odd step: `ek_s | zero`.
    pub fn of_key(key: &KemPublic) -> Self {
        Self(join(&[key.as_bytes()]))
    }

    /// The field of an even step from 2 on: `ct_s | zero`.
    pub fn of_ciphertext(ciphertext: &KemCiphertext) -> Self {
        Self(join(&[ciphertext.as_bytes()]))
    }

    /// `IK_B`, `EK_B` and `ct_0`, if this is the field of step 0.
    pub fn handshake(&self) -> (DhPublic, DhPublic, KemCiphertext) {
        (
            DhPublic(self.part::<0, 32>()),
            DhPublic(self.part::<32, 32>()),
            KemCiphertext(Box::new(self.part::<64, KEM_CIPHERTEXT_LEN>())),
        )
    }

    /// `ek_s`, if this is the field of an odd step.
    pub fn key(&self) -> KemPublic {
        KemPublic(Box::new(self.part::<0, KEM_PUBLIC_LEN>()))
    }

    /// `ct_s`, if this is the field of an even step from 2 on.
    pub fn ciphertext(&self) -> KemCiphertext {
        KemCiphertext(Box::new(self.part::<0, KEM_CIPHERTEXT_LEN>()))
    }

    /// Whether the last 64 bytes are zero, as in every step but 0 (SW-116).
    pub fn is_padded(&self) -> bool {
        self.part::<KEM_PUBLIC_LEN, 64>() == [0; 64]
    }

    fn part<const AT: usize, const N: usize>(&self) -> [u8; N] {
        part::<AT, N, KEM_FIELD_LEN>(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_gives_back_the_bytes_it_took() {
        assert_eq!(DhPublic::new([7; 32]).as_bytes(), &[7; 32]);
        assert_eq!(KemPublic::new([8; 1_568]).as_bytes(), &[8; 1_568]);
        assert_eq!(KemField::new([9; 1_632]).as_bytes(), &[9; 1_632]);
        assert_eq!(Tag::new([6; 32]).as_bytes(), &[6; 32]);
        assert_eq!(KemSeed::new(Zeroizing::new([5; 64])).as_bytes(), &[5; 64]);
        assert_eq!(Plaintext::new(Zeroizing::new([4; 4_096])).as_bytes(), &[4; 4_096]);
        assert_ne!(StepDigest::new([1; 32]), StepDigest::new([2; 32]));
    }

    /// Trap R03.
    #[test]
    fn debug_output_never_shows_a_secret() {
        macro_rules! shown {
            ($($name:ident: $len:expr),*) => {
                [$((stringify!($name), format!("{:?}", $name::new(Zeroizing::new([0xab; $len]))))),*]
            };
        }
        for (name, shown) in shown!(
            DhSecret: 32, DhShared: 32, KemShared: 32, OobSecret: 32, FlowSeed: 32, RootKey: 32,
            ChainKey: 32, MessageKey: 32, FreshRandom: 32, KemSeed: 64, EnvelopeKeys: 64,
            Plaintext: 4_096
        ) {
            assert_eq!(shown, format!("{name}(<redacted>)"));
        }
    }
}
