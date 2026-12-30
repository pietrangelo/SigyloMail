//! Deterministic doubles of the ports. They are arithmetic, not cryptography:
//! consistent enough for two sessions to agree, and transparent enough to count
//! every operation and to follow every secret.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    convert::Infallible,
    rc::Rc,
};

use rand_core::{CryptoRng, TryCryptoRng, TryRng};
use thiserror::Error;
use zeroize::Zeroizing;

use super::{
    AuthHash, ChainKey, Change, DhPublic, DhSecret, DhShared, DiffieHellman, Effect, Envelope,
    EnvelopeKeys, FlowSeed, Fresh, FreshRandom, HandshakeSecrets, InvalidKemPublic, KemCiphertext,
    KemField, KemPublic, KemSeed, KemShared, MessageCipher, MessageKey, NonContributory, OobSecret,
    OpenError, Plaintext, PublicBlock, RootContext, RootKey, RootSecrets, SessionKem,
    SessionKeySchedule, SessionStore, StepDigest, SuiteFailure, Tag, TranscriptHash,
};

pub type Key = [u8; 32];

/// Stretches `parts` into `N` bytes. Two inputs that differ in one word never
/// collide while they are absorbed: every step is a bijection of the state.
pub fn toy<const N: usize>(domain: &str, parts: &[&[u8]]) -> [u8; N] {
    let mut state = 0xcbf2_9ce4_8422_2325_u64;
    let mut absorb = |word: u64| {
        state = (state ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29);
    };
    for part in std::iter::once(&domain.as_bytes()).chain(parts) {
        absorb(part.len() as u64);
        for chunk in part.chunks(8) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            absorb(u64::from_le_bytes(word));
        }
    }
    let mut out = [0; N];
    for chunk in out.chunks_mut(8) {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut word = state;
        word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        word ^= word >> 31;
        chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
    }
    out
}

fn pair(bytes: [u8; 64]) -> (Key, Key) {
    (bytes[..32].try_into().unwrap(), bytes[32..].try_into().unwrap())
}

/// The group of the toy exchange: the integers modulo a prime of 61 bits.
const PRIME: u64 = (1 << 61) - 1;

fn power(base: u64, mut exponent: u64) -> u64 {
    let times = |a: u64, b: u64| (u128::from(a) * u128::from(b) % u128::from(PRIME)) as u64;
    let (mut result, mut square) = (1, base % PRIME);
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = times(result, square);
        }
        square = times(square, square);
        exponent >>= 1;
    }
    result
}

fn exponent(secret: &Key) -> u64 {
    u64::from_le_bytes(toy("exponent", &[secret]))
}

pub fn dh_public(secret: &Key) -> Key {
    let element = power(3, exponent(secret)).to_le_bytes();
    let mut public = [0; 32];
    public[..8].copy_from_slice(&element);
    public[8..].copy_from_slice(&toy::<24>("tail", &[&element]));
    public
}

/// Like X25519 with its highest bit, it ignores part of the public key: here all
/// but the first 8 bytes. Only the derivations that bind the key notice.
pub fn dh_shared(ours: &Key, theirs: &Key) -> Option<Key> {
    let shared = power(u64::from_le_bytes(theirs[..8].try_into().unwrap()), exponent(ours));
    (shared > 1).then(|| toy("dh", &[&shared.to_le_bytes()]))
}

/// Two public keys that contribute nothing.
pub const LOW_ORDER: [Key; 2] = {
    let mut one = [0; 32];
    one[0] = 1;
    [[0; 32], one]
};

/// A key is canonical if its first byte is not 0xff.
pub fn kem_public(seed: &[u8; 64]) -> [u8; 1_568] {
    let mut public = toy("ek", &[seed]);
    public[0] &= 0x7f;
    public
}

pub fn not_canonical(mut key: [u8; 1_568]) -> [u8; 1_568] {
    key[0] = 0xff;
    key
}

pub fn kem_shared(public: &[u8; 1_568], ciphertext: &[u8; 1_568]) -> Key {
    toy("ss", &[public, ciphertext])
}

pub fn transcript(auth: &Key, block: &[u8], kem: &[u8]) -> Key {
    toy("th", &[auth, block, kem])
}

/// The inputs of one root step.
#[derive(Clone, Copy, Debug)]
pub struct RootStep<'a> {
    pub root: Key,
    pub dh: Key,
    pub ss: Option<Key>,
    pub th: Key,
    pub step: u32,
    pub ratchet: Key,
    pub previous: Key,
    pub kem: &'a [u8; 1_632],
}

impl RootStep<'_> {
    /// `RK'` and `CK_s`.
    pub fn derive(&self) -> (Key, Key) {
        let ss = self.ss.as_ref().map_or(&[][..], |ss| ss);
        pair(toy(
            "root",
            &[
                &self.root,
                &self.dh,
                ss,
                &self.th,
                &self.step.to_be_bytes(),
                &self.ratchet,
                &self.previous,
                self.kem,
            ],
        ))
    }
}

/// `CK_{n+1}` and `mk_n`.
pub fn chain(chain: &Key) -> (Key, Key) {
    pair(toy("chain", &[chain]))
}

fn envelope_keys(key: &Key, fresh: &Key) -> [u8; 64] {
    toy("message", &[key, fresh])
}

fn encrypt(keys: &[u8; 64], text: &[u8; 4_096]) -> Box<[u8; 4_096]> {
    let mut out: Box<[u8; 4_096]> = Box::new(toy("stream", &[&keys[..32]]));
    out.iter_mut().zip(text).for_each(|(byte, text)| *byte ^= text);
    out
}

fn tag(keys: &[u8; 64], th: &Key, signed: &[&[u8]]) -> Key {
    toy("tag", &[&keys[32..], th, &signed.concat()])
}

/// An envelope written by hand from the table of RFC 0003, §6, with a valid tag
/// under a chain that starts at `chain_key`. It can say what no honest sender says.
#[derive(Clone, Copy)]
pub struct ByHand<'a> {
    pub chain_key: Key,
    pub th: Key,
    pub step: u32,
    pub pn: u32,
    pub n: u32,
    pub ratchet: Key,
    pub kem: &'a [u8; 1_632],
    pub text: &'a [u8; 4_096],
}

impl ByHand<'_> {
    pub fn seal(&self) -> Vec<u8> {
        let mut position = self.chain_key;
        for _ in 0..self.n {
            position = chain(&position).0;
        }
        let fresh = [0x5f; 32];
        let keys = envelope_keys(&chain(&position).1, &fresh);
        let mut bytes = [
            &[1, 1, 0, 0][..],
            &self.step.to_be_bytes(),
            &self.pn.to_be_bytes(),
            &self.n.to_be_bytes(),
            &fresh,
            &self.ratchet,
            self.kem,
            &encrypt(&keys, self.text)[..],
        ]
        .concat();
        let tag = tag(&keys, &self.th, &[&bytes]);
        bytes.extend(tag);
        bytes
    }
}

/// One use of a port, with the secrets that went in and came out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    GenerateDh {
        secret: Key,
    },
    /// `shared` is `None` if the key of the peer contributes nothing.
    Agree {
        ours: Key,
        shared: Option<Key>,
    },
    GenerateKem {
        seed: [u8; 64],
    },
    Check,
    Encapsulate {
        shared: Option<Key>,
    },
    Decapsulate {
        seed: [u8; 64],
        shared: Key,
    },
    Transcript,
    Handshake {
        oob: Key,
        dh: [Key; 3],
        ss: Key,
        root: Key,
        flow_seed: Key,
    },
    /// `context` is a digest of what the step binds besides its secrets.
    Root {
        before: Key,
        dh: Key,
        ss: Option<Key>,
        step: u32,
        context: Key,
        root: Key,
        chain: Key,
    },
    Chain {
        before: Key,
        after: Key,
        key: Key,
    },
    Fresh {
        rnd: Key,
    },
    Keys {
        key: Key,
        fresh: Key,
    },
    Digest,
    Seal {
        keys: [u8; 64],
        text: Key,
    },
    /// Only an authentic envelope is decrypted.
    Open {
        authentic: bool,
    },
}

impl Event {
    /// Comparing digests and checking a public key derive nothing.
    pub fn derives(&self) -> bool {
        !matches!(self, Self::Check | Self::Digest)
    }
}

pub fn derivations(events: &[Event]) -> usize {
    events.iter().filter(|event| event.derives()).count()
}

pub fn roots(events: &[Event]) -> usize {
    events.iter().filter(|event| matches!(event, Event::Root { .. })).count()
}

pub fn chains(events: &[Event]) -> usize {
    events.iter().filter(|event| matches!(event, Event::Chain { .. })).count()
}

/// Whether some envelope was decrypted.
pub fn decrypted(events: &[Event]) -> bool {
    events.contains(&Event::Open { authentic: true })
}

/// A suite that writes down every call. Its clones share the record.
#[derive(Clone, Default)]
pub struct FakeSuite {
    events: Rc<RefCell<Vec<Event>>>,
    /// How many fallible calls still work before one fails.
    until_failure: Rc<Cell<Option<usize>>>,
}

impl FakeSuite {
    /// The fallible call with this index, from now, fails once.
    pub fn fail_at(&self, index: usize) {
        self.until_failure.set(Some(index));
    }

    /// Cancels the failure. Returns whether it was still to come.
    pub fn stop_failing(&self) -> bool {
        self.until_failure.take().is_some()
    }

    pub fn events(&self) -> Vec<Event> {
        self.events.borrow().clone()
    }

    /// Where the record is now, for [`since`](Self::since).
    pub fn mark(&self) -> usize {
        self.events.borrow().len()
    }

    pub fn since(&self, mark: usize) -> Vec<Event> {
        self.events.borrow()[mark..].to_vec()
    }

    /// The events since the last time, which are then forgotten.
    pub fn take_events(&self) -> Vec<Event> {
        self.events.take()
    }

    fn record(&self, event: Event) {
        self.events.borrow_mut().push(event);
    }

    fn fallible(&self) -> Result<(), SuiteFailure> {
        match self.until_failure.get() {
            Some(0) => {
                self.until_failure.set(None);
                Err(SuiteFailure)
            }
            left => {
                self.until_failure.set(left.map(|left| left - 1));
                Ok(())
            }
        }
    }
}

fn draw<const N: usize>(rng: &mut impl CryptoRng) -> [u8; N] {
    let mut bytes = [0; N];
    rng.fill_bytes(&mut bytes);
    bytes
}

impl DiffieHellman for FakeSuite {
    fn generate_dh(&self, rng: &mut impl CryptoRng) -> (DhSecret, DhPublic) {
        let secret = draw(rng);
        self.record(Event::GenerateDh { secret });
        (DhSecret::new(Zeroizing::new(secret)), DhPublic::new(dh_public(&secret)))
    }

    fn agree(&self, ours: &DhSecret, theirs: &DhPublic) -> Result<DhShared, NonContributory> {
        let shared = dh_shared(ours.as_bytes(), theirs.as_bytes());
        self.record(Event::Agree { ours: *ours.as_bytes(), shared });
        shared.map(|shared| DhShared::new(Zeroizing::new(shared))).ok_or(NonContributory)
    }
}

impl SessionKem for FakeSuite {
    fn generate_kem(&self, rng: &mut impl CryptoRng) -> (KemSeed, KemPublic) {
        let seed = draw(rng);
        self.record(Event::GenerateKem { seed });
        (KemSeed::new(Zeroizing::new(seed)), KemPublic::new(kem_public(&seed)))
    }

    fn check(&self, key: &KemPublic) -> Result<(), InvalidKemPublic> {
        self.record(Event::Check);
        if key.as_bytes()[0] == 0xff { Err(InvalidKemPublic) } else { Ok(()) }
    }

    fn encapsulate(
        &self,
        to: &KemPublic,
        rng: &mut impl CryptoRng,
    ) -> Result<(KemCiphertext, KemShared), InvalidKemPublic> {
        let to = to.as_bytes();
        if to[0] == 0xff {
            self.record(Event::Encapsulate { shared: None });
            return Err(InvalidKemPublic);
        }
        let ciphertext = toy("ct", &[to, &draw::<32>(rng)]);
        let shared = kem_shared(to, &ciphertext);
        self.record(Event::Encapsulate { shared: Some(shared) });
        Ok((KemCiphertext::new(ciphertext), KemShared::new(Zeroizing::new(shared))))
    }

    fn decapsulate(&self, seed: &KemSeed, ciphertext: &KemCiphertext) -> KemShared {
        let seed = *seed.as_bytes();
        let shared = kem_shared(&kem_public(&seed), ciphertext.as_bytes());
        self.record(Event::Decapsulate { seed, shared });
        KemShared::new(Zeroizing::new(shared))
    }
}

impl SessionKeySchedule for FakeSuite {
    fn transcript(&self, auth: &AuthHash, block: &PublicBlock, kem: &KemField) -> TranscriptHash {
        self.record(Event::Transcript);
        TranscriptHash::new(transcript(auth.as_bytes(), &block.encode()[..], kem.as_bytes()))
    }

    fn handshake(
        &self,
        oob: &OobSecret,
        secrets: HandshakeSecrets,
        th: &TranscriptHash,
    ) -> Result<(RootKey, FlowSeed), SuiteFailure> {
        self.fallible()?;
        let oob = *oob.as_bytes();
        let dh = [&secrets.identity_prekey, &secrets.ephemeral_identity, &secrets.ephemeral_prekey]
            .map(|shared| *shared.as_bytes());
        let ss = *secrets.kem.as_bytes();
        let (root, flow_seed) =
            pair(toy("handshake", &[&oob, &dh[0], &dh[1], &dh[2], &ss, th.as_bytes()]));
        self.record(Event::Handshake { oob, dh, ss, root, flow_seed });
        Ok((RootKey::new(Zeroizing::new(root)), FlowSeed::new(Zeroizing::new(flow_seed))))
    }

    fn root(
        &self,
        root: &RootKey,
        secrets: RootSecrets,
        context: &RootContext<'_>,
    ) -> Result<(RootKey, ChainKey), SuiteFailure> {
        self.fallible()?;
        let (dh, ss) = match secrets {
            RootSecrets::Classical(dh) => (*dh.as_bytes(), None),
            RootSecrets::Hybrid(dh, ss) => (*dh.as_bytes(), Some(*ss.as_bytes())),
        };
        let step = RootStep {
            root: *root.as_bytes(),
            dh,
            ss,
            th: *context.th.as_bytes(),
            step: context.step,
            ratchet: *context.ratchet.as_bytes(),
            previous: *context.previous.as_bytes(),
            kem: context.kem.as_bytes(),
        };
        let (root, chain) = step.derive();
        self.record(Event::Root {
            before: step.root,
            dh,
            ss,
            step: step.step,
            context: root_context(&step),
            root,
            chain,
        });
        Ok((RootKey::new(Zeroizing::new(root)), ChainKey::new(Zeroizing::new(chain))))
    }

    fn chain(&self, before: &ChainKey) -> Result<(ChainKey, MessageKey), SuiteFailure> {
        self.fallible()?;
        let before = *before.as_bytes();
        let (after, key) = chain(&before);
        self.record(Event::Chain { before, after, key });
        Ok((ChainKey::new(Zeroizing::new(after)), MessageKey::new(Zeroizing::new(key))))
    }

    fn fresh(
        &self,
        key: &MessageKey,
        rnd: &FreshRandom,
        plaintext: &Plaintext,
    ) -> Result<Fresh, SuiteFailure> {
        self.fallible()?;
        self.record(Event::Fresh { rnd: *rnd.as_bytes() });
        Ok(Fresh::new(toy("fresh", &[key.as_bytes(), rnd.as_bytes(), plaintext.as_bytes()])))
    }

    fn envelope_keys(&self, key: MessageKey, fresh: &Fresh) -> Result<EnvelopeKeys, SuiteFailure> {
        self.fallible()?;
        self.record(Event::Keys { key: *key.as_bytes(), fresh: *fresh.as_bytes() });
        Ok(EnvelopeKeys::new(Zeroizing::new(envelope_keys(key.as_bytes(), fresh.as_bytes()))))
    }

    fn step_digest(&self, ratchet: &DhPublic, kem: &KemField) -> StepDigest {
        self.record(Event::Digest);
        StepDigest::new(toy("digest", &[ratchet.as_bytes(), kem.as_bytes()]))
    }
}

/// What a root step binds besides its secrets, in one value.
pub fn root_context(step: &RootStep<'_>) -> Key {
    let number = step.step.to_be_bytes();
    toy("context", &[&step.th, &number, &step.ratchet, &step.previous, step.kem])
}

impl MessageCipher for FakeSuite {
    fn seal(
        &self,
        keys: EnvelopeKeys,
        th: &TranscriptHash,
        head: &[u8; 1_712],
        plaintext: &Plaintext,
    ) -> Result<(Box<[u8; 4_096]>, Tag), SuiteFailure> {
        self.fallible()?;
        let keys = *keys.as_bytes();
        self.record(Event::Seal { keys, text: toy("text", &[plaintext.as_bytes()]) });
        let sealed = encrypt(&keys, plaintext.as_bytes());
        let tag = tag(&keys, th.as_bytes(), &[head, &sealed[..]]);
        Ok((sealed, Tag::new(tag)))
    }

    fn open(
        &self,
        keys: EnvelopeKeys,
        th: &TranscriptHash,
        envelope: &Envelope,
    ) -> Result<Plaintext, OpenError> {
        self.fallible().map_err(OpenError::Suite)?;
        let (keys, bytes) = (*keys.as_bytes(), envelope.as_bytes());
        let authentic = tag(&keys, th.as_bytes(), &[&bytes[..5_808]]) == bytes[5_808..];
        self.record(Event::Open { authentic });
        if !authentic {
            return Err(OpenError::NotAuthentic);
        }
        let text = encrypt(&keys, bytes[1_712..5_808].try_into().unwrap());
        Ok(Plaintext::new(Zeroizing::new(*text)))
    }
}

/// A repeatable generator that remembers what it gave. Two with the same seed
/// give the same bytes, like a cloned machine.
#[derive(Clone)]
pub struct FakeRng {
    seed: u64,
    pub draws: Vec<Vec<u8>>,
}

impl FakeRng {
    pub fn new(seed: u64) -> Self {
        Self { seed, draws: Vec::new() }
    }

    /// The sizes of the draws from number `first` on.
    pub fn sizes_from(&self, first: usize) -> Vec<usize> {
        self.draws[first..].iter().map(Vec::len).collect()
    }
}

impl TryRng for FakeRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        let index = self.draws.len() as u64;
        let stream: [u8; 64] = toy("rng", &[&self.seed.to_be_bytes(), &index.to_be_bytes()]);
        out.copy_from_slice(&stream[..out.len()]);
        self.draws.push(out.to_vec());
        Ok(())
    }
}

impl TryCryptoRng for FakeRng {}

/// What a transaction was for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Replied,
    Accepted,
    Sent,
    DepositedAgain,
    Received,
    NewDay,
}

/// How the next transaction goes wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Crash {
    /// The store says that nothing was saved.
    Refuses,
    /// The process dies before anything is saved.
    DiesBefore,
    /// The process dies when everything is saved, before anyone knows.
    DiesAfter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("disk full")]
pub struct DiskFull;

/// The durable side of one client. A clone is a disk image: keeping it and going
/// back to it is a rollback.
#[derive(Clone, Default)]
pub struct FakeStore {
    pub state: Vec<u8>,
    /// Every envelope closed in blobs, in order.
    pub outbox: Vec<Vec<u8>>,
    /// Every plaintext delivered, in order.
    pub inbox: Vec<Vec<u8>>,
    /// ACK_DELETEs queued by transactions.
    pub acks: usize,
    /// `th` and `flow_seed`, as they came with the first transaction.
    pub flows: Option<(Key, Key)>,
    pub commits: Vec<Kind>,
    /// What goes wrong at the next transaction, once.
    pub crash: Option<Crash>,
}

impl SessionStore for FakeStore {
    type Error = DiskFull;

    fn commit(&mut self, change: Change<'_>) -> Result<(), DiskFull> {
        let crash = self.crash.take();
        match crash {
            Some(Crash::Refuses) => return Err(DiskFull),
            Some(Crash::DiesBefore) => die(),
            Some(Crash::DiesAfter) | None => {}
        }
        self.state = change.state.as_bytes().to_vec();
        let kind = match change.effect {
            Effect::Replied { envelope, th, flow_seed } => {
                self.outbox.push(envelope.as_bytes().to_vec());
                self.flows = Some((*th.as_bytes(), *flow_seed.as_bytes()));
                Kind::Replied
            }
            Effect::Accepted { plaintext, th, flow_seed } => {
                self.inbox.push(plaintext.as_bytes().to_vec());
                self.flows = Some((*th.as_bytes(), *flow_seed.as_bytes()));
                self.acks += 1;
                Kind::Accepted
            }
            Effect::Sent { envelope } => {
                self.outbox.push(envelope.as_bytes().to_vec());
                Kind::Sent
            }
            Effect::DepositedAgain { envelope } => {
                self.outbox.push(envelope.as_bytes().to_vec());
                Kind::DepositedAgain
            }
            Effect::Received { plaintext } => {
                self.inbox.push(plaintext.as_bytes().to_vec());
                self.acks += 1;
                Kind::Received
            }
            Effect::NewDay => Kind::NewDay,
        };
        self.commits.push(kind);
        if crash == Some(Crash::DiesAfter) {
            die();
        }
        Ok(())
    }
}

/// Carried by the unwinding of a process that died in [`FakeStore::commit`].
pub struct Died;

fn die() -> ! {
    // Unlike `panic!`, it prints nothing.
    std::panic::resume_unwind(Box::new(Died))
}

/// Which primitive the adversary can break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    Nothing,
    X25519,
    MlKem,
}

/// Whoever copied a saved state once and afterwards only listens. It knows the
/// secrets that appear in those bytes and everything that follows from them.
pub struct Thief {
    known: HashSet<Key>,
}

impl Thief {
    /// `events` are all those of both sides, before and after the theft.
    pub fn new(stolen: &[u8], events: &[Event], broken: Broken) -> Self {
        let windows: HashSet<&[u8]> = stolen.windows(32).collect();
        let secrets = events.iter().flat_map(secrets_of);
        let mut thief =
            Self { known: secrets.filter(|secret| windows.contains(&secret[..])).collect() };
        loop {
            let before = thief.known.len();
            events.iter().for_each(|event| thief.learn(event, broken));
            if thief.known.len() == before {
                return thief;
            }
        }
    }

    pub fn knows(&self, secret: &Key) -> bool {
        self.known.contains(secret)
    }

    fn learn(&mut self, event: &Event, broken: Broken) {
        let known = |secret: &Key| self.known.contains(secret);
        let half = |seed: &[u8; 64], at: usize| known(&seed[at..at + 32].try_into().unwrap());
        let learnt: Vec<Key> = match event {
            Event::Agree { ours, shared: Some(shared) }
                if broken == Broken::X25519 || known(ours) =>
            {
                vec![*shared]
            }
            Event::Encapsulate { shared: Some(shared) } if broken == Broken::MlKem => {
                vec![*shared]
            }
            Event::Decapsulate { seed, shared }
                if broken == Broken::MlKem || (half(seed, 0) && half(seed, 32)) =>
            {
                vec![*shared]
            }
            Event::Root { before, dh, ss, root, chain, .. }
                if known(before) && known(dh) && ss.as_ref().is_none_or(known) =>
            {
                vec![*root, *chain]
            }
            Event::Chain { before, after, key } if known(before) => vec![*after, *key],
            _ => return,
        };
        self.known.extend(learnt);
    }
}

/// Every secret that an event mentions, in pieces of 32 bytes.
fn secrets_of(event: &Event) -> Vec<Key> {
    match event {
        Event::GenerateDh { secret } => vec![*secret],
        Event::Agree { ours, shared } => std::iter::once(*ours).chain(*shared).collect(),
        Event::GenerateKem { seed } => <[Key; 2]>::from(pair(*seed)).to_vec(),
        Event::Encapsulate { shared } => shared.iter().copied().collect(),
        Event::Decapsulate { seed, shared } => {
            let (d, z) = pair(*seed);
            vec![d, z, *shared]
        }
        Event::Handshake { oob, dh, ss, root, flow_seed } => {
            [&[*oob, *ss, *root, *flow_seed][..], dh].concat()
        }
        Event::Root { before, dh, ss, root, chain, .. } => {
            [*before, *dh, *root, *chain].into_iter().chain(*ss).collect()
        }
        Event::Chain { before, after, key } => vec![*before, *after, *key],
        Event::Keys { key, .. } => vec![*key],
        Event::Fresh { rnd } => vec![*rnd],
        Event::Check
        | Event::Transcript
        | Event::Digest
        | Event::Seal { .. }
        | Event::Open { .. } => Vec::new(),
    }
}
