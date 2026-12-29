//! Deterministic doubles of the ports. They are arithmetic, not cryptography:
//! they show in which order and with which arguments the use cases call a suite.
//! They can also lie, as a broken or hostile adapter would.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::{
    cell::{Cell, RefCell},
    convert::Infallible,
    rc::Rc,
};

use rand_core::{CryptoRng, TryCryptoRng, TryRng};
use sigylowire_core::{
    AuthenticationFailed, Epoch, EpochLog, EpochLogUnavailable, HEADER_LEN, NodeId, PAYLOAD_LEN,
    PREFIX_LEN, ReplayError, ReplayGuard, ReplayTag,
};
use zeroize::Zeroizing;

use super::ports::{HeaderCipher, HybridKem, KeyDerivation, PayloadCipher, SuiteFailure};
use crate::core::{
    layer::{HEADER_MAC_LEN, KEM_CIPHERTEXT_LEN, ROUTING_LEN},
    position::HopPosition,
    secrets::{HeaderKeys, LayerSecret, PayloadKey, Prk},
};

/// Stretches `parts`, joined, into `N` bytes. FNV-1a absorbs, SplitMix64
/// expands. `domain` keeps the different uses apart.
fn toy<const N: usize>(domain: &str, parts: &[&[u8]]) -> [u8; N] {
    let absorbed = [domain.as_bytes()]
        .iter()
        .chain(parts)
        .copied()
        .flatten()
        .fold(0xcbf2_9ce4_8422_2325_u64, |state, byte| {
            (state ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
    let mut state = absorbed;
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

fn xor(bytes: &mut [u8], stream: &[u8]) {
    bytes.iter_mut().zip(stream).for_each(|(byte, key)| *byte ^= key);
}

/// One use of a port, with the arguments joined as the library would see them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    Encapsulate { to: [u8; 32], draw: Vec<u8> },
    Decapsulate { ciphertext: Vec<u8> },
    Extract { salt: Vec<u8>, ikm: [u8; 32] },
    Digest { bytes: Vec<u8> },
    Expand { prk: [u8; 32], info: Vec<u8>, len: usize },
    Seal { enc: [u8; 32], mac: [u8; 32], ad: Vec<u8>, body: Vec<u8> },
    Open { enc: [u8; 32], mac: [u8; 32], ad: Vec<u8>, body: Vec<u8> },
    Encrypt { key: Vec<u8>, payload: Vec<u8> },
    Decrypt { key: Vec<u8> },
}

/// How a suite misbehaves.
#[derive(Clone, Copy)]
pub enum Lie {
    /// `decapsulate` refuses every ciphertext.
    RefusesCiphertexts,
    /// `decapsulate` returns a secret that nobody shares.
    WrongSecret,
    /// `open` accepts any MAC and decrypts.
    AcceptsAnyMac,
    /// `decrypt` changes this byte of its output.
    DirtyPayload(usize),
    /// `expand` fails at the call with this index.
    FailsToExpand(usize),
    /// `encrypt` fails at the call with this index and leaves the plaintext.
    FailsToEncrypt(usize),
    /// `encrypt` does not come back: the library panics.
    PanicsOnEncrypt,
    /// `decrypt` does its work and then says that it failed.
    FailsToDecrypt,
}

/// A suite that writes down every call. Its clones share the record.
#[derive(Clone, Default)]
pub struct FakeSuite {
    calls: Rc<RefCell<Vec<Call>>>,
    lie: Rc<Cell<Option<Lie>>>,
}

impl FakeSuite {
    pub fn lying(lie: Lie) -> Self {
        let suite = Self::default();
        suite.lie.set(Some(lie));
        suite
    }

    /// Stops lying.
    pub fn repent(&self) {
        self.lie.set(None);
    }

    /// The calls since the last time, which are then forgotten.
    pub fn take_calls(&self) -> Vec<Call> {
        self.calls.take()
    }

    /// How many of the calls on record are of this kind.
    fn count(&self, wanted: fn(&Call) -> bool) -> usize {
        self.calls.borrow().iter().filter(|call| wanted(call)).count()
    }

    fn record(&self, call: Call) {
        self.calls.borrow_mut().push(call);
    }
}

/// Held by the opener under test. The test keeps a `Weak` to `alive` and sees
/// when the key is dropped.
pub struct FakePrivateKey {
    pub bytes: [u8; 32],
    pub alive: Rc<()>,
}

impl HybridKem for FakeSuite {
    type PublicKey = [u8; 32];
    type PrivateKey = FakePrivateKey;

    fn encapsulate(
        &self,
        to: &[u8; 32],
        rng: &mut impl CryptoRng,
    ) -> (Box<[u8; KEM_CIPHERTEXT_LEN]>, LayerSecret) {
        let mut draw = [0; 64];
        rng.fill_bytes(&mut draw);
        self.record(Call::Encapsulate { to: *to, draw: draw.to_vec() });
        let ciphertext = toy("ciphertext", &[to, &draw]);
        (Box::new(ciphertext), LayerSecret::new(Zeroizing::new(shared_secret(to, &ciphertext))))
    }

    fn decapsulate(
        &self,
        key: &FakePrivateKey,
        ciphertext: &[u8; KEM_CIPHERTEXT_LEN],
    ) -> Result<LayerSecret, AuthenticationFailed> {
        self.record(Call::Decapsulate { ciphertext: ciphertext.to_vec() });
        let mut secret = shared_secret(&key.bytes, ciphertext);
        match self.lie.get() {
            Some(Lie::RefusesCiphertexts) => return Err(AuthenticationFailed),
            Some(Lie::WrongSecret) => secret[0] ^= 1,
            _ => {}
        }
        Ok(LayerSecret::new(Zeroizing::new(secret)))
    }
}

impl KeyDerivation for FakeSuite {
    fn extract(&self, salt: &[u8], ikm: &LayerSecret) -> Prk {
        self.record(Call::Extract { salt: salt.to_vec(), ikm: *ikm.as_bytes() });
        Prk::new(Zeroizing::new(toy("extract", &[salt, ikm.as_bytes()])))
    }

    fn expand<const N: usize>(
        &self,
        prk: &Prk,
        info: &[&[u8]],
    ) -> Result<Zeroizing<[u8; N]>, SuiteFailure> {
        let index = self.count(|call| matches!(call, Call::Expand { .. }));
        self.record(Call::Expand { prk: *prk.as_bytes(), info: info.concat(), len: N });
        if matches!(self.lie.get(), Some(Lie::FailsToExpand(failing)) if failing == index) {
            return Err(SuiteFailure);
        }
        Ok(Zeroizing::new(expand(prk.as_bytes(), &info.concat())))
    }

    fn digest(&self, bytes: &[u8]) -> [u8; 32] {
        self.record(Call::Digest { bytes: bytes.to_vec() });
        toy("digest", &[bytes])
    }
}

impl HeaderCipher for FakeSuite {
    fn seal(&self, keys: &HeaderKeys, ad: &[&[u8]], body: &mut [u8]) -> [u8; HEADER_MAC_LEN] {
        let (enc, mac) = (*keys.enc(), *keys.mac());
        self.record(Call::Seal { enc, mac, ad: ad.concat(), body: body.to_vec() });
        seal(&enc, &mac, &ad.concat(), body)
    }

    fn open(
        &self,
        keys: &HeaderKeys,
        ad: &[&[u8]],
        body: &mut [u8],
        mac: &[u8; HEADER_MAC_LEN],
    ) -> Result<(), AuthenticationFailed> {
        let (enc, mac_key) = (*keys.enc(), *keys.mac());
        self.record(Call::Open { enc, mac: mac_key, ad: ad.concat(), body: body.to_vec() });
        let genuine = toy("mac", &[&mac_key, &ad.concat(), body]) == *mac;
        if !genuine && !matches!(self.lie.get(), Some(Lie::AcceptsAnyMac)) {
            return Err(AuthenticationFailed);
        }
        xor(body, &toy::<HEADER_LEN>("stream", &[&enc]));
        Ok(())
    }
}

impl PayloadCipher for FakeSuite {
    fn encrypt(
        &self,
        key: &PayloadKey,
        payload: &mut [u8; PAYLOAD_LEN],
    ) -> Result<(), SuiteFailure> {
        let key = key.as_bytes();
        let index = self.count(|call| matches!(call, Call::Encrypt { .. }));
        self.record(Call::Encrypt { key: key.to_vec(), payload: payload.to_vec() });
        if matches!(self.lie.get(), Some(Lie::FailsToEncrypt(failing)) if failing == index) {
            return Err(SuiteFailure);
        }
        assert!(!matches!(self.lie.get(), Some(Lie::PanicsOnEncrypt)), "as the lie says");
        xor(payload, &toy::<PAYLOAD_LEN>("payload", &[key]));
        Ok(())
    }

    fn decrypt(
        &self,
        key: &PayloadKey,
        payload: &mut [u8; PAYLOAD_LEN],
    ) -> Result<(), SuiteFailure> {
        let key = key.as_bytes();
        self.record(Call::Decrypt { key: key.to_vec() });
        xor(payload, &toy::<PAYLOAD_LEN>("payload", &[key]));
        match self.lie.get() {
            Some(Lie::DirtyPayload(at)) => payload[at] ^= 0x80,
            Some(Lie::FailsToDecrypt) => return Err(SuiteFailure),
            _ => {}
        }
        Ok(())
    }
}

/// The secret that a key and a ciphertext give.
pub fn shared_secret(key: &[u8; 32], ciphertext: &[u8; KEM_CIPHERTEXT_LEN]) -> [u8; 32] {
    toy("secret", &[key, ciphertext])
}

/// What `expand` gives for these arguments.
pub fn expand<const N: usize>(prk: &[u8; 32], info: &[u8]) -> [u8; N] {
    toy("expand", &[prk, info])
}

fn seal(enc: &[u8; 32], mac: &[u8; 32], ad: &[u8], body: &mut [u8]) -> [u8; HEADER_MAC_LEN] {
    xor(body, &toy::<HEADER_LEN>("stream", &[enc]));
    toy("mac", &[mac, ad, body])
}

/// Adds or removes a payload layer: in this double the two are the same.
pub fn toggle_layer(key: &[u8; 192], payload: &mut [u8]) {
    xor(payload, &toy::<PAYLOAD_LEN>("payload", &[key]));
}

/// Section 6.2 written out a second time, straight on the toy functions. The
/// tests compare the key schedule and the builder with this, not with themselves.
pub struct ByTheBook {
    pub ciphertext: [u8; KEM_CIPHERTEXT_LEN],
    pub prefix: [u8; PREFIX_LEN],
    /// Every derivation, in the order of the specification.
    pub derivations: Vec<Call>,
    pub enc: [u8; 32],
    pub mac: [u8; 32],
    pub payload: [u8; 192],
    pub replay: [u8; 32],
}

impl ByTheBook {
    pub fn new(
        key: &[u8; 32],
        ciphertext: [u8; KEM_CIPHERTEXT_LEN],
        prefix: [u8; PREFIX_LEN],
        node: NodeId,
        position: HopPosition,
    ) -> Self {
        let salt = b"SigyloWire/1/layer";
        let secret = shared_secret(key, &ciphertext);
        let prk: [u8; 32] = toy("extract", &[salt, &secret]);
        let mut context = prefix.to_vec();
        context.extend(node.as_bytes());
        context.push(position.index());
        context.extend(toy::<32>("digest", &[&ciphertext]));

        let info = |label: &[u8]| [label, &context].concat();
        let header: [u8; 32] = expand(&prk, &info(b"header"));
        let derivation = |prk: [u8; 32], info: Vec<u8>, len: usize| Call::Expand { prk, info, len };
        let derivations = vec![
            Call::Extract { salt: salt.to_vec(), ikm: secret },
            Call::Digest { bytes: ciphertext.to_vec() },
            derivation(prk, info(b"header"), 32),
            derivation(header, b"enc".to_vec(), 32),
            derivation(header, b"mac".to_vec(), 32),
            derivation(prk, info(b"payload"), 192),
            derivation(prk, info(b"replay"), 32),
        ];
        Self {
            ciphertext,
            prefix,
            derivations,
            enc: expand(&header, b"enc"),
            mac: expand(&header, b"mac"),
            payload: expand(&prk, &info(b"payload")),
            replay: expand(&prk, &info(b"replay")),
        }
    }

    /// What the header's MAC covers besides the sealed part.
    pub fn associated_data(&self) -> Vec<u8> {
        [&self.prefix[..], &self.ciphertext].concat()
    }

    /// An authentic layer with any routing bytes, even forbidden ones, at the
    /// start of a header field full of filler.
    pub fn seal(&self, routing: &[u8; ROUTING_LEN], next_layers: &[u8]) -> Box<[u8; HEADER_LEN]> {
        let mut body = [routing, next_layers].concat();
        let mac = seal(&self.enc, &self.mac, &self.associated_data(), &mut body);
        let layer = [&self.ciphertext[..], &body, &mac].concat();
        let mut header = Box::new([0x5a; HEADER_LEN]);
        header[..layer.len()].copy_from_slice(&layer);
        header
    }
}

/// A repeatable generator that counts the bytes it gave.
#[derive(Default)]
pub struct FakeRng {
    pub fills: Vec<usize>,
}

impl FakeRng {
    /// What the fill number `index` returns, if it is 64 bytes long.
    pub fn draw(index: usize) -> [u8; 64] {
        toy("rng", &[&index.to_be_bytes()])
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
        let stream = toy::<HEADER_LEN>("rng", &[&self.fills.len().to_be_bytes()]);
        self.fills.push(out.len());
        out.copy_from_slice(&stream[..out.len()]);
        Ok(())
    }
}

impl TryCryptoRng for FakeRng {}

/// Accepts every tag and remembers it.
#[derive(Default)]
pub struct Tags(pub Vec<(Epoch, [u8; 32])>);

impl ReplayGuard for Tags {
    fn register(&mut self, epoch: Epoch, tag: ReplayTag) -> Result<(), ReplayError> {
        self.0.push((epoch, *tag.as_bytes()));
        Ok(())
    }

    fn forget_before(&mut self, _: Epoch) {}
}

/// An epoch log that always works.
pub struct NoLog;

impl EpochLog for NoLog {
    fn record_opened(&mut self, _: Epoch) -> Result<(), EpochLogUnavailable> {
        Ok(())
    }
}
