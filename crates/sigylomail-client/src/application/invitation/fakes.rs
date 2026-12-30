//! Deterministic doubles of the ports of the invitation. The derivations are those
//! of the doubles of the session: arithmetic, not cryptography.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
};

use rand_core::CryptoRng;
use sigylowire_core::SlotDay;
use thiserror::Error;
use zeroize::Zeroizing;

use super::{
    CardDigest, CardSecret, InvitationChange, InvitationFlowSecret, InvitationSchedule,
    InvitationSecret, InvitationStore, InviterRandom, Known,
};
use crate::application::session::{
    AuthHash, ChainKey, DhPublic, DhSecret, DhShared, DiffieHellman, Envelope, EnvelopeKeys,
    FlowSeed, Fresh, FreshRandom, HandshakeSecrets, InvalidKemPublic, KemCiphertext, KemField,
    KemPublic, KemSeed, KemShared, MessageCipher, MessageKey, NonContributory, OobSecret,
    OpenError, Plaintext, PublicBlock, Record, RootContext, RootKey, RootSecrets, SessionKem,
    SessionKeySchedule, StepDigest, SuiteFailure, Tag, TranscriptHash,
    fakes::{FakeSuite, Key, toy},
};

pub fn invitation_checksum(head: &[u8]) -> [u8; 4] {
    toy("invitation checksum", &[head])
}

pub fn auth_hash(version_and_flags: [u8; 2], expiry: u32, ra: &Key, block: &[u8]) -> Key {
    toy("auth", &[&version_and_flags, &expiry.to_be_bytes(), ra, block])
}

pub fn card_digest(identity: &Key, ephemeral: &Key) -> Key {
    toy("card", &[identity, ephemeral])
}

pub fn card_checksum(head: &[u8], auth: &Key) -> [u8; 4] {
    toy("card checksum", &[head, auth])
}

pub fn in_person_secret(inv: &Key, conf: &Key) -> Key {
    toy("in person", &[inv, conf])
}

pub fn flow_secret(inv: &Key) -> Key {
    toy("pinv", &[inv])
}

pub fn safety_bytes(th: &Key) -> [u8; 60] {
    toy("safety", &[th])
}

/// One use of [`InvitationSchedule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    InvitationChecksum,
    AuthHash,
    CardDigest,
    CardChecksum,
    InPersonSecret,
    FlowSecret,
    SafetyBytes,
}

/// A suite that writes down every use of [`InvitationSchedule`]. For the ports of the
/// session it is a [`FakeSuite`].
#[derive(Default)]
pub struct FakeSchedule {
    pub session: FakeSuite,
    calls: RefCell<Vec<Call>>,
    /// The derivation that can fail does.
    pub broken: Cell<bool>,
}

impl FakeSchedule {
    /// The calls since the last time, which are then forgotten.
    pub fn take_calls(&self) -> Vec<Call> {
        self.calls.take()
    }

    fn record(&self, call: Call) {
        self.calls.borrow_mut().push(call);
    }
}

impl InvitationSchedule for FakeSchedule {
    fn invitation_checksum(&self, head: &[u8; 70]) -> [u8; 4] {
        self.record(Call::InvitationChecksum);
        invitation_checksum(head)
    }

    fn auth_hash(
        &self,
        version_and_flags: [u8; 2],
        expiry: SlotDay,
        ra: &InviterRandom,
        block: &[u8; 1_636],
    ) -> AuthHash {
        self.record(Call::AuthHash);
        AuthHash::new(auth_hash(version_and_flags, expiry.get(), ra.as_bytes(), block))
    }

    fn card_digest(&self, identity: &DhPublic, ephemeral: &DhPublic) -> CardDigest {
        self.record(Call::CardDigest);
        CardDigest::new(card_digest(identity.as_bytes(), ephemeral.as_bytes()))
    }

    fn card_checksum(&self, head: &[u8; 65], auth: &AuthHash) -> [u8; 4] {
        self.record(Call::CardChecksum);
        card_checksum(head, auth.as_bytes())
    }

    fn in_person_secret(&self, inv: &InvitationSecret, conf: &CardSecret) -> OobSecret {
        self.record(Call::InPersonSecret);
        OobSecret::new(Zeroizing::new(in_person_secret(inv.as_bytes(), conf.as_bytes())))
    }

    fn flow_secret(&self, inv: &InvitationSecret) -> InvitationFlowSecret {
        self.record(Call::FlowSecret);
        InvitationFlowSecret::new(Zeroizing::new(flow_secret(inv.as_bytes())))
    }

    fn safety_bytes(&self, th: &TranscriptHash) -> Result<[u8; 60], SuiteFailure> {
        self.record(Call::SafetyBytes);
        if self.broken.get() { Err(SuiteFailure) } else { Ok(safety_bytes(th.as_bytes())) }
    }
}

impl DiffieHellman for FakeSchedule {
    fn generate_dh(&self, rng: &mut impl CryptoRng) -> (DhSecret, DhPublic) {
        self.session.generate_dh(rng)
    }

    fn agree(&self, ours: &DhSecret, theirs: &DhPublic) -> Result<DhShared, NonContributory> {
        self.session.agree(ours, theirs)
    }
}

impl SessionKem for FakeSchedule {
    fn generate_kem(&self, rng: &mut impl CryptoRng) -> (KemSeed, KemPublic) {
        self.session.generate_kem(rng)
    }

    fn check(&self, key: &KemPublic) -> Result<(), InvalidKemPublic> {
        self.session.check(key)
    }

    fn encapsulate(
        &self,
        to: &KemPublic,
        rng: &mut impl CryptoRng,
    ) -> Result<(KemCiphertext, KemShared), InvalidKemPublic> {
        self.session.encapsulate(to, rng)
    }

    fn decapsulate(&self, seed: &KemSeed, ciphertext: &KemCiphertext) -> KemShared {
        self.session.decapsulate(seed, ciphertext)
    }
}

impl SessionKeySchedule for FakeSchedule {
    fn transcript(&self, auth: &AuthHash, block: &PublicBlock, kem: &KemField) -> TranscriptHash {
        self.session.transcript(auth, block, kem)
    }

    fn handshake(
        &self,
        oob: &OobSecret,
        secrets: HandshakeSecrets,
        th: &TranscriptHash,
    ) -> Result<(RootKey, FlowSeed), SuiteFailure> {
        self.session.handshake(oob, secrets, th)
    }

    fn root(
        &self,
        root: &RootKey,
        secrets: RootSecrets,
        context: &RootContext<'_>,
    ) -> Result<(RootKey, ChainKey), SuiteFailure> {
        self.session.root(root, secrets, context)
    }

    fn chain(&self, chain: &ChainKey) -> Result<(ChainKey, MessageKey), SuiteFailure> {
        self.session.chain(chain)
    }

    fn fresh(
        &self,
        key: &MessageKey,
        rnd: &FreshRandom,
        plaintext: &Plaintext,
    ) -> Result<Fresh, SuiteFailure> {
        self.session.fresh(key, rnd, plaintext)
    }

    fn envelope_keys(&self, key: MessageKey, fresh: &Fresh) -> Result<EnvelopeKeys, SuiteFailure> {
        self.session.envelope_keys(key, fresh)
    }

    fn step_digest(&self, ratchet: &DhPublic, kem: &KemField) -> StepDigest {
        self.session.step_digest(ratchet, kem)
    }
}

impl MessageCipher for FakeSchedule {
    fn seal(
        &self,
        keys: EnvelopeKeys,
        th: &TranscriptHash,
        head: &[u8; 1_712],
        plaintext: &Plaintext,
    ) -> Result<(Box<[u8; 4_096]>, Tag), SuiteFailure> {
        self.session.seal(keys, th, head, plaintext)
    }

    fn open(
        &self,
        keys: EnvelopeKeys,
        th: &TranscriptHash,
        envelope: &Envelope,
    ) -> Result<Plaintext, OpenError> {
        self.session.open(keys, th, envelope)
    }
}

/// What a transaction was for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Saved {
    Issued,
    CardScanned,
    Cancelled,
    Prepared,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("disk full")]
pub struct DiskFull;

/// The durable side of a client: one invitation at the inviter, or any number of
/// them at the replier.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FakeDisk {
    /// The record, until a cancellation deletes it.
    pub record: Option<Vec<u8>>,
    /// `pinv` and the expiry day, after a cancellation.
    pub remains: Option<(Key, u32)>,
    /// What the replier knows, by `pinv`: a record, or `None` once answered.
    pub known: BTreeMap<Key, Option<Vec<u8>>>,
    /// The records of the cards of the replier, by `pinv`.
    pub cards: BTreeMap<Key, Vec<u8>>,
    pub commits: Vec<Saved>,
    /// Every transaction is refused and changes nothing.
    pub full: bool,
    /// Every question is refused.
    pub unreadable: bool,
}

impl FakeDisk {
    /// What the transaction of the reply deletes at the replier: the keys, not the card.
    pub fn replied(&mut self) {
        self.record = None;
        self.known.values_mut().for_each(|known| *known = None);
    }

    /// What the first valid message of the inviter deletes.
    pub fn heard_from_the_inviter(&mut self) {
        self.cards.clear();
    }
}

impl InvitationStore for FakeDisk {
    type Error = DiskFull;

    fn commit(&mut self, change: InvitationChange<'_>) -> Result<(), DiskFull> {
        if self.full {
            return Err(DiskFull);
        }
        let (saved, record) = match change {
            InvitationChange::Issued(record) => (Saved::Issued, Some(record)),
            InvitationChange::CardScanned(record) => (Saved::CardScanned, Some(record)),
            InvitationChange::Prepared { flows, replier, card } => {
                if let Some(card) = card {
                    self.cards.insert(*flows.as_bytes(), card.as_bytes().to_vec());
                }
                self.known.insert(*flows.as_bytes(), Some(replier.as_bytes().to_vec()));
                (Saved::Prepared, Some(replier))
            }
            InvitationChange::Cancelled { flows, expiry } => {
                self.remains = Some((*flows.as_bytes(), expiry.get()));
                (Saved::Cancelled, None)
            }
        };
        self.record = record.map(|record| record.as_bytes().to_vec());
        self.commits.push(saved);
        Ok(())
    }

    fn known(&self, flows: &InvitationFlowSecret) -> Result<Option<Known>, DiskFull> {
        if self.unreadable {
            return Err(DiskFull);
        }
        let record = |bytes: &Vec<u8>| Record::new(Zeroizing::new(bytes[..].into()));
        Ok(self.known.get(flows.as_bytes()).map(|known| match known {
            Some(bytes) => Known::Prepared(record(bytes)),
            None => Known::Answered(self.cards.get(flows.as_bytes()).map(record)),
        }))
    }
}
