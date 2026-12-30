use rand_core::CryptoRng;

use crate::core::session::{
    block::PublicBlock,
    envelope::Envelope,
    layout::{ENVELOPE_HEAD_LEN, PLAINTEXT_LEN},
    outcome::{InvalidKemPublic, NonContributory, OpenError, SuiteFailure},
    record::Record,
    values::{
        AuthHash, ChainKey, DhPublic, DhSecret, DhShared, EnvelopeKeys, FlowSeed, Fresh,
        FreshRandom, KemCiphertext, KemField, KemPublic, KemSeed, KemShared, MessageKey, OobSecret,
        Plaintext, RootKey, StepDigest, Tag, TranscriptHash,
    },
};

/// Port: X25519. The secret is the 32 bytes before clamping.
pub trait DiffieHellman {
    /// A new key pair. Takes exactly one fill of 32 bytes from `rng`.
    fn generate_dh(&self, rng: &mut impl CryptoRng) -> (DhSecret, DhPublic);

    /// The secret shared with the owner of `theirs`.
    ///
    /// # Errors
    ///
    /// [`NonContributory`] if the result is 32 zero bytes (SW-111).
    fn agree(&self, ours: &DhSecret, theirs: &DhPublic) -> Result<DhShared, NonContributory>;
}

/// Port: ML-KEM-1024. The private key is its seed.
pub trait SessionKem {
    /// A new key pair. Takes exactly one fill of 64 bytes from `rng`: the seed.
    fn generate_kem(&self, rng: &mut impl CryptoRng) -> (KemSeed, KemPublic);

    /// The modulus check of FIPS 203 (SW-110, SW-123).
    ///
    /// # Errors
    ///
    /// [`InvalidKemPublic`] if a coefficient is out of range.
    fn check(&self, key: &KemPublic) -> Result<(), InvalidKemPublic>;

    /// Shares a new secret with the owner of `to`. Takes exactly one fill of 32
    /// bytes from `rng`.
    ///
    /// # Errors
    ///
    /// [`InvalidKemPublic`]: it repeats the check, so that a key that fails it is
    /// never used.
    fn encapsulate(
        &self,
        to: &KemPublic,
        rng: &mut impl CryptoRng,
    ) -> Result<(KemCiphertext, KemShared), InvalidKemPublic>;

    /// Finds the secret in `ciphertext`. It never reports an altered ciphertext:
    /// it returns another secret (trap D10).
    fn decapsulate(&self, seed: &KemSeed, ciphertext: &KemCiphertext) -> KemShared;
}

/// Port: the derivations of RFC 0003, §3 to §5, one method each. The labels are
/// written only in the implementer.
pub trait SessionKeySchedule {
    /// `th`. `kem` is the field of step 0: `IK_B | EK_B | ct_0`.
    fn transcript(&self, auth: &AuthHash, block: &PublicBlock, kem: &KemField) -> TranscriptHash;

    /// `RK_h` and `flow_seed`. Extraction and expansion together: `hs` does not
    /// come out.
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: never a key that was not derived. The same goes for the
    /// other methods.
    fn handshake(
        &self,
        oob: &OobSecret,
        secrets: HandshakeSecrets,
        th: &TranscriptHash,
    ) -> Result<(RootKey, FlowSeed), SuiteFailure>;

    /// `RK'` and `CK_s`. `prk` does not come out.
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`].
    fn root(
        &self,
        root: &RootKey,
        secrets: RootSecrets,
        context: &RootContext<'_>,
    ) -> Result<(RootKey, ChainKey), SuiteFailure>;

    /// `CK_{n+1}` and `mk_n`.
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`].
    fn chain(&self, chain: &ChainKey) -> Result<(ChainKey, MessageKey), SuiteFailure>;

    /// `fresh`, from the randomness and the plaintext (SW-115).
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`].
    fn fresh(
        &self,
        key: &MessageKey,
        rnd: &FreshRandom,
        plaintext: &Plaintext,
    ) -> Result<Fresh, SuiteFailure>;

    /// `ke | km`. The message key ends here.
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`].
    fn envelope_keys(&self, key: MessageKey, fresh: &Fresh) -> Result<EnvelopeKeys, SuiteFailure>;

    /// `SHA-256(R_s | kem_s)`.
    fn step_digest(&self, ratchet: &DhPublic, kem: &KemField) -> StepDigest;
}

/// The secrets of the handshake, in the order of `ikm`.
pub struct HandshakeSecrets {
    /// `DH(IK_B, PK_A)`.
    pub identity_prekey: DhShared,
    /// `DH(EK_B, IK_A)`.
    pub ephemeral_identity: DhShared,
    /// `DH(EK_B, PK_A)`.
    pub ephemeral_prekey: DhShared,
    /// `SS_0`.
    pub kem: KemShared,
}

/// The two forms of `ikm_s`. A root step cannot forget the KEM secret by passing
/// `None` (SW-113).
pub enum RootSecrets {
    /// `DH_s`: step 0 and the odd ones.
    Classical(DhShared),
    /// `DH_s | SS_s`: the even steps from 2 on.
    Hybrid(DhShared, KemShared),
}

/// What a root step binds besides its secrets.
pub struct RootContext<'a> {
    /// The handshake.
    pub th: &'a TranscriptHash,
    /// `s`.
    pub step: u32,
    /// `R_s`.
    pub ratchet: &'a DhPublic,
    /// `R_{s-1}`; `PK_A` for step 0.
    pub previous: &'a DhPublic,
    /// `kem_s`.
    pub kem: &'a KemField,
}

/// Port: ChaCha20 and HMAC-SHA256, encrypt-then-MAC. The keys are single-use and
/// passed by value.
pub trait MessageCipher {
    /// Encrypts. `head` is `envelope[0..1712]`. Returns `c` and `tag`.
    ///
    /// # Errors
    ///
    /// [`SuiteFailure`]: nothing was encrypted.
    fn seal(
        &self,
        keys: EnvelopeKeys,
        th: &TranscriptHash,
        head: &[u8; ENVELOPE_HEAD_LEN],
        plaintext: &Plaintext,
    ) -> Result<(Box<[u8; PLAINTEXT_LEN]>, Tag), SuiteFailure>;

    /// Verifies the whole tag, in constant time, before decrypting (SW-117).
    ///
    /// # Errors
    ///
    /// [`OpenError`]: it never returns unauthenticated text.
    fn open(
        &self,
        keys: EnvelopeKeys,
        th: &TranscriptHash,
        envelope: &Envelope,
    ) -> Result<Plaintext, OpenError>;
}

/// Everything a session needs. Whatever implements the four ports has it.
pub trait SessionSuite: DiffieHellman + SessionKem + SessionKeySchedule + MessageCipher {}

impl<S: DiffieHellman + SessionKem + SessionKeySchedule + MessageCipher> SessionSuite for S {}

/// Port: one transaction of one session. The caller builds it knowing the contact
/// and, for an envelope, the slots and the keys of its two blobs.
pub trait SessionStore {
    /// Why the save failed.
    type Error: ::core::error::Error;

    /// Saves the state and carries out the whole effect, durably, or neither.
    ///
    /// # Errors
    ///
    /// An error means that nothing was saved. If that is not certain, the
    /// implementer must not return: the session is loaded again from the store.
    fn commit(&mut self, change: Change<'_>) -> Result<(), Self::Error>;
}

/// What one transaction saves.
pub struct Change<'a> {
    /// The whole new state.
    pub state: &'a Record,
    /// What must happen together with it.
    pub effect: Effect<'a>,
}

/// The rest of a transaction, by the operation that caused it.
pub enum Effect<'a> {
    /// The replier's reply. Close the envelope in its blobs and save them, save
    /// the roots of the flows, delete the record of the replier with its keys
    /// (SW-112). The record of its card stays (SW-142).
    Replied {
        /// Envelope 0 of step 0.
        envelope: &'a Envelope,
        /// `transcript_hash`.
        th: &'a TranscriptHash,
        /// From which the roots of the flows come.
        flow_seed: &'a FlowSeed,
    },
    /// The first message at the inviter. Save the plaintext and the roots, do the
    /// deletions of SW-138, queue the ACK_DELETE.
    Accepted {
        /// The first message.
        plaintext: &'a Plaintext,
        /// `transcript_hash`.
        th: &'a TranscriptHash,
        /// From which the roots of the flows come.
        flow_seed: &'a FlowSeed,
    },
    /// Close the envelope in its blobs and save them (SW-118).
    Sent {
        /// The new envelope.
        envelope: &'a Envelope,
    },
    /// As `Sent`, for the last envelope in a new slot (SW-119).
    DepositedAgain {
        /// The same bytes as the first time.
        envelope: &'a Envelope,
    },
    /// Save the plaintext and queue the ACK_DELETE (SW-122). At the replier, the first
    /// one deletes the record of the card (SW-142).
    Received {
        /// The message.
        plaintext: &'a Plaintext,
    },
    /// Only the state (SW-127).
    NewDay,
}
