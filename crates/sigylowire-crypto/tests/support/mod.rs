//! Shared fixtures, and a second composition of the frame.
//!
//! [`ByHand`] builds frames from the text of RFC 0001, sections 6.2 and 6.3,
//! straight on the primitives and without a line of `sigylowire-mix`. It can also
//! build what an honest builder refuses to: authentic layers with forbidden
//! instructions, or with a KEM share that contributes nothing.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
};

use blake2::{Blake2bMac, digest::consts::U32};
use chacha20::{
    ChaCha20, ChaCha20Rng,
    cipher::{KeyIvInit, StreamCipher},
};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use rand_core::{CryptoRng, SeedableRng, TryCryptoRng, TryRng};
use sha2::{Digest, Sha256};
use sigylowire_core::{
    Admitted, AuthenticationFailed, Command, DiscardReason, EPOCH_SECONDS, Epoch, EpochKeys,
    EpochLog, EpochLogUnavailable, EpochWindow, FRAME_LEN, HEADER_LAYER_LEN, HEADER_LEN, HopDelay,
    InMemoryReplayGuard, NODE_ID_LEN, NodeId, NodeIngress, PAYLOAD_LEN, PREFIX_LEN,
    REQUEST_BODY_LEN, REQUEST_LEN, ReplayError, ReplayGuard, ReplayTag, Request, SURB_LEN, Surb,
    UnixTime,
};
use sigylowire_crypto::{NodePrivateKey, NodePublicKey, PostQuantumSuite};
use sigylowire_mix::{
    EdgeHop, FrameBuilder, HopPosition, KEM_CIPHERTEXT_LEN, LayerOpener, MixHop, PAYLOAD_KEY_LEN,
    ROUTING_LEN, Route,
};
use x_wing::{Decapsulate, DecapsulationKey, Decapsulator, Encapsulate};
use zeroize::Zeroizing;

pub const NOW: Epoch = Epoch::new(1_000);
pub const DELAYS: [u32; 3] = [10, 2_000, 300_000];
pub const HEADER_AT: usize = PREFIX_LEN + NODE_ID_LEN;
pub const PAYLOAD_AT: usize = HEADER_AT + HEADER_LEN;
/// Where the X25519 share starts in an X-Wing ciphertext.
pub const X25519_AT: usize = 1_088;

pub const FORGED: DiscardReason = DiscardReason::Authentication(AuthenticationFailed);
pub const REPLAYED: DiscardReason = DiscardReason::Replay(ReplayError::Replayed);

pub type Wire = Box<[u8; FRAME_LEN]>;
pub type Node = NodeIngress<LayerOpener<PostQuantumSuite>, InMemoryReplayGuard, NoLog>;

pub fn id(position: HopPosition) -> NodeId {
    NodeId::new([0x10 + position.index(); NODE_ID_LEN])
}

pub fn seed(position: HopPosition) -> [u8; 32] {
    [0x20 + position.index(); 32]
}

pub fn private_key(position: HopPosition) -> NodePrivateKey {
    NodePrivateKey::from_seed(&Zeroizing::new(seed(position)))
}

pub fn route() -> Route<NodePublicKey> {
    route_with(|position| private_key(position).public_key())
}

/// The same nodes with other keys, as in another epoch.
pub fn route_with(key: impl Fn(HopPosition) -> NodePublicKey) -> Route<NodePublicKey> {
    let [first, second, third, edge] = HopPosition::ALL;
    let mix = |position, millis| MixHop {
        id: id(position),
        key: key(position),
        delay: HopDelay::from_millis(millis).unwrap(),
    };
    Route::new(
        [mix(first, DELAYS[0]), mix(second, DELAYS[1]), mix(third, DELAYS[2])],
        EdgeHop { id: id(edge), key: key(edge) },
    )
    .unwrap()
}

pub fn request() -> Request {
    request_in(NOW)
}

/// The same, with a reply block of `epoch`.
pub fn request_in(epoch: Epoch) -> Request {
    let mut surb = [0x33; SURB_LEN];
    surb[..4].copy_from_slice(&epoch.get().to_be_bytes());
    Request::new(Command::Deposit, Surb::from_bytes(&surb), &[0x44; REQUEST_BODY_LEN])
}

/// The same bytes at every call: tests that need two draws keep the generator.
pub fn rng() -> ChaCha20Rng {
    ChaCha20Rng::from_seed([42; 32])
}

pub fn wrap(rng: &mut impl CryptoRng) -> Wire {
    FrameBuilder::new(PostQuantumSuite).wrap(&route(), request(), rng).unwrap().wire
}

pub fn now() -> UnixTime {
    UnixTime::from_seconds(u64::from(NOW.get()) * EPOCH_SECONDS + EPOCH_SECONDS / 2)
}

pub struct NoLog;

impl EpochLog for NoLog {
    fn record_opened(&mut self, _: Epoch) -> Result<(), EpochLogUnavailable> {
        Ok(())
    }
}

pub fn ingress(id: NodeId, opener: LayerOpener<PostQuantumSuite>, now: UnixTime) -> Node {
    let guard = InMemoryReplayGuard::new(64.try_into().unwrap());
    NodeIngress::new(id, opener, guard, NoLog, EpochWindow::starting_at(now))
}

/// The honest node at `position`.
pub fn node(position: HopPosition) -> Node {
    let mut opener = LayerOpener::new(PostQuantumSuite, id(position), position);
    opener.install_key(NOW, private_key(position)).unwrap();
    ingress(id(position), opener, now())
}

pub fn forwarded(position: HopPosition, wire: &Wire, rng: &mut impl CryptoRng) -> Wire {
    match node(position).accept(now(), &wire[..], rng) {
        Ok(Admitted::Forward(forward)) => forward.wire,
        other => panic!("{position:?} did not forward: {other:?}"),
    }
}

/// The genuine frame as each of the four nodes receives it.
pub fn journey(rng: &mut impl CryptoRng) -> [Wire; 4] {
    let first = wrap(rng);
    let second = forwarded(HopPosition::First, &first, rng);
    let third = forwarded(HopPosition::Second, &second, rng);
    let edge = forwarded(HopPosition::Third, &third, rng);
    [first, second, third, edge]
}

pub fn reason_of(node: &mut Node, wire: &Wire) -> DiscardReason {
    match node.accept(now(), &wire[..], &mut rng()) {
        Err(discarded) => discarded.reason(),
        Ok(admitted) => panic!("accepted: {admitted:?}"),
    }
}

/// Where the filler starts in a frame that the node at `position` receives.
pub fn filler_at(position: HopPosition) -> usize {
    HEADER_AT + HEADER_LAYER_LEN * (5 - usize::from(position.index()))
}

/// Whether some 16 bytes in a row, at any two offsets, appear in both.
pub fn share_a_block(a: &[u8], b: &[u8]) -> bool {
    let blocks: HashSet<&[u8]> = a.windows(16).collect();
    b.windows(16).any(|block| blocks.contains(block))
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Routing instructions, byte by byte.
pub fn routing(command: u8, millis: u32, next: &[u8; 32]) -> [u8; ROUTING_LEN] {
    [&[command, 0, 0, 0][..], &millis.to_be_bytes(), next].concat().try_into().unwrap()
}

/// What an honest sender writes for `position`.
pub fn honest_routing(position: HopPosition) -> [u8; ROUTING_LEN] {
    let [_, second, third, edge] = HopPosition::ALL;
    match position {
        HopPosition::First => routing(1, DELAYS[0], id(second).as_bytes()),
        HopPosition::Second => routing(1, DELAYS[1], id(third).as_bytes()),
        HopPosition::Third => routing(1, DELAYS[2], id(edge).as_bytes()),
        HopPosition::Edge => routing(2, 0, &[0; 32]),
    }
}

/// A frame composed without the builder, starting at the node `first`.
pub struct ByHand {
    pub first: HopPosition,
    /// Instructions for `first`. Those after it are honest.
    pub routing: [u8; ROUTING_LEN],
    /// Replaces the X25519 share of `first`, whose keys then come from the secret
    /// that a node without checks would compute.
    pub x25519_share: Option<[u8; 32]>,
}

impl ByHand {
    pub fn honest(first: HopPosition) -> Self {
        Self { first, routing: honest_routing(first), x25519_share: None }
    }

    pub fn build(&self, rng: &mut impl CryptoRng) -> Wire {
        let mut prefix = [1, 1, 1, 0, 0, 0, 0, 0];
        prefix[4..].copy_from_slice(&NOW.get().to_be_bytes());
        let mut layers = Vec::new();
        let mut payload = [&[0; 16][..], request().as_bytes()].concat();
        let route = HopPosition::ALL.into_iter().filter(|p| p.index() >= self.first.index());
        for position in route.rev() {
            let own = position == self.first;
            let key = DecapsulationKey::from(seed(position));
            let (ciphertext, secret) = key.encapsulation_key().encapsulate_with_rng(rng);
            let mut ciphertext: [u8; KEM_CIPHERTEXT_LEN] = ciphertext.into();
            let mut secret: [u8; 32] = secret.into();
            if let Some(share) = self.x25519_share.filter(|_| own) {
                ciphertext[X25519_AT..].copy_from_slice(&share);
                secret = key.decapsulate((&ciphertext).into()).into();
            }
            let keys = HandKeys::derive(&secret, &prefix, &id(position), position, &ciphertext);
            let routing = if own { self.routing } else { honest_routing(position) };
            let mut sealed = [&routing[..], &layers].concat();
            stream(&keys.enc, &mut sealed);
            let mac = hmac_sha256(&keys.mac, &[&prefix[..], &ciphertext, &sealed].concat());
            layers = [&ciphertext[..], &sealed, &mac].concat();
            wide_encrypt(&keys.payload, &mut payload);
        }
        layers.resize(HEADER_LEN, 0x5a);
        [&prefix[..], id(self.first).as_bytes(), &layers, &payload].concat().try_into().unwrap()
    }
}

struct HandKeys {
    enc: [u8; 32],
    mac: [u8; 32],
    payload: [u8; PAYLOAD_KEY_LEN],
}

impl HandKeys {
    fn derive(
        secret: &[u8; 32],
        prefix: &[u8; PREFIX_LEN],
        node: &NodeId,
        position: HopPosition,
        ciphertext: &[u8],
    ) -> Self {
        let hash = sha256(ciphertext);
        let context = [&prefix[..], node.as_bytes(), &[position.index()], &hash].concat();
        let prk = Hkdf::<Sha256>::new(Some(b"SigyloWire/1/layer"), secret);
        let mut header = [0; 32];
        prk.expand(&[b"header", &context[..]].concat(), &mut header).unwrap();
        let header = Hkdf::<Sha256>::from_prk(&header).unwrap();
        let mut keys = Self { enc: [0; 32], mac: [0; 32], payload: [0; PAYLOAD_KEY_LEN] };
        header.expand(b"enc", &mut keys.enc).unwrap();
        header.expand(b"mac", &mut keys.mac).unwrap();
        prk.expand(&[b"payload", &context[..]].concat(), &mut keys.payload).unwrap();
        keys
    }
}

/// ChaCha20 of RFC 8439 with a zero nonce, from counter 0.
pub fn stream(key: &[u8; 32], bytes: &mut [u8]) {
    ChaCha20::new(key.into(), &[0; 12].into()).apply_keystream(bytes);
}

pub fn hmac_sha256(key: &[u8], bytes: &[u8]) -> [u8; 32] {
    <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .unwrap()
        .chain_update(bytes)
        .finalize()
        .into_bytes()
        .into()
}

/// LIONESS as section 6.3 spells it out, four rounds from top to bottom.
pub fn wide_encrypt(key: &[u8; PAYLOAD_KEY_LEN], block: &mut [u8]) {
    let (k1, rest) = key.split_at(32);
    let (k2, rest) = rest.split_at(64);
    let (k3, k4) = rest.split_at(32);
    let (left, right) = block.split_at_mut(32);
    for (stream_key, hash_key) in [(k1, k2), (k3, k4)] {
        let round_key: [u8; 32] = std::array::from_fn(|i| left[i] ^ stream_key[i]);
        stream(&round_key, right);
        let hash = <Blake2bMac<U32> as KeyInit>::new_from_slice(hash_key)
            .unwrap()
            .chain_update(&*right)
            .finalize()
            .into_bytes();
        left.iter_mut().zip(hash).for_each(|(byte, mask)| *byte ^= mask);
    }
}

/// A generator that returns what the test wrote, and then has nothing left.
pub struct Script(pub Vec<u8>);

impl TryRng for Script {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        assert!(out.len() <= self.0.len(), "the script holds only {} bytes", self.0.len());
        let rest = self.0.split_off(out.len());
        out.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

impl TryCryptoRng for Script {}

/// A file of `name = hex` lines from `vectors/`.
pub struct Vectors(HashMap<&'static str, Vec<u8>>);

impl Vectors {
    pub fn parse(text: &'static str) -> Self {
        let values = text
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.split_once(" = ").unwrap())
            .map(|(name, hex)| (name, unhex(hex)))
            .collect();
        Self(values)
    }

    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.0.get(name).map(Vec::as_slice)
    }

    pub fn bytes(&self, name: &str) -> &[u8] {
        self.0.get(name).unwrap_or_else(|| panic!("no vector named {name}"))
    }

    pub fn array<const N: usize>(&self, name: &str) -> [u8; N] {
        self.bytes(name).try_into().unwrap()
    }
}

pub fn unhex(text: &str) -> Vec<u8> {
    let digits: String = text.split_whitespace().collect();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

/// One node of a vector.
pub struct Hop<'a> {
    pub vector: &'a Vectors,
    pub position: HopPosition,
}

impl Hop<'_> {
    pub fn bytes(&self, name: &str) -> &[u8] {
        self.vector.bytes(&format!("hop{}.{name}", self.position.index()))
    }

    pub fn array<const N: usize>(&self, name: &str) -> [u8; N] {
        self.bytes(name).try_into().unwrap()
    }

    pub fn id(&self) -> NodeId {
        NodeId::new(self.array("id"))
    }

    pub fn private_key(&self) -> NodePrivateKey {
        NodePrivateKey::from_seed(&Zeroizing::new(self.array("seed")))
    }

    pub fn public_key(&self) -> NodePublicKey {
        NodePublicKey::from_bytes(&self.array("pk")).unwrap()
    }

    pub fn delay(&self) -> HopDelay {
        let millis = self.bytes("routing")[4..8].try_into().unwrap();
        HopDelay::from_millis(u32::from_be_bytes(millis)).unwrap()
    }
}

pub fn hops(vector: &Vectors) -> [Hop<'_>; 4] {
    HopPosition::ALL.map(|position| Hop { vector, position })
}

/// Accepts one tag and keeps it for the test.
pub struct Tag(pub Option<(Epoch, [u8; 32])>);

impl ReplayGuard for Tag {
    fn register(&mut self, epoch: Epoch, tag: ReplayTag) -> Result<(), ReplayError> {
        self.0 = Some((epoch, *tag.as_bytes()));
        Ok(())
    }

    fn forget_before(&mut self, _: Epoch) {}
}

/// The route of a vector: identifiers, keys and delays of its hops.
pub fn vector_route(vector: &Vectors) -> Route<NodePublicKey> {
    let [first, second, third, edge] = hops(vector);
    let mix = |hop: &Hop<'_>| MixHop { id: hop.id(), key: hop.public_key(), delay: hop.delay() };
    Route::new(
        [mix(&first), mix(&second), mix(&third)],
        EdgeHop { id: edge.id(), key: edge.public_key() },
    )
    .unwrap()
}

const _: () = assert!(PAYLOAD_LEN == 16 + REQUEST_LEN);
