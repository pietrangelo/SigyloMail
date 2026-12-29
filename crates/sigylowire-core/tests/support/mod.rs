//! Shared fixtures. `TestHop` is a test adapter, not a protocol proposal, and it
//! is not post-quantum: it composes HKDF-SHA256 and ChaCha20-Poly1305 so that
//! tampering is caught by real authentication, not by a stub that agrees with
//! the test. As in the specification, it authenticates its header layer at every
//! hop and the payload only at the last one.
//!
//! Only the first header layer means something, as at the last hop of a route:
//! unique (4) | hops left (1) | ... | tag (16). The rest is filler.
//!
//! Tests that need it, fixed vectors or threads live here because the rings of
//! `src/` allow none of them. The real suite is tested in `sigylowire-crypto`.
#![allow(dead_code, clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::sync::{Arc, Mutex};

use chacha20::ChaCha20Rng;
use chacha20::rand_core::SeedableRng;
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{AeadInOut, Nonce, Tag},
};
use hkdf::Hkdf;
use sha2::Sha256;
use sigylowire_core::{
    Action, AuthenticationFailed, Command, EPOCH_SECONDS, Epoch, EpochLog, EpochLogUnavailable,
    EpochWindow, FRAME_LEN, Frame, FrameOpener, HEADER_LAYER_LEN, HEADER_LEN, HopDelay, HopsLeft,
    InMemoryReplayGuard, Kind, NODE_ID_LEN, NodeId, NodeIngress, Opened, PAYLOAD_CHECK_LEN,
    PAYLOAD_LEN, Plaintext, REPLAY_TAG_LEN, REQUEST_BODY_LEN, REQUEST_LEN, Relay, ReplayGuard,
    ReplayTag, Request, SURB_LEN, SessionId, Surb, SurbId, UnixTime,
};

/// Epoch in the middle of which most tests take place.
pub const NOW: Epoch = Epoch::new(1_000);
pub const NODE: NodeId = NodeId::new([7; NODE_ID_LEN]);
pub const NEXT_HOP: NodeId = NodeId::new([9; NODE_ID_LEN]);
pub const HOP_DELAY_MS: u32 = 250;
pub const SESSION: SessionId = SessionId::new([0x5e; 16]);
pub const SURB_ID: SurbId = SurbId::new([0x1d; 16]);
/// In the place of the hops left: this hop is the gateway of a client.
const TO_CLIENT: u8 = 0xc1;
const MAC_AT: usize = HEADER_LAYER_LEN - 16;

pub type Wire = Box<[u8; FRAME_LEN]>;

pub fn middle_of(epoch: Epoch) -> UnixTime {
    UnixTime::from_seconds(u64::from(epoch.get()) * EPOCH_SECONDS + EPOCH_SECONDS / 2)
}

/// A reply block of `epoch`, and nothing else recognisable.
pub fn surb_bytes(epoch: Epoch) -> [u8; SURB_LEN] {
    let mut bytes = [0x33; SURB_LEN];
    bytes[..4].copy_from_slice(&epoch.get().to_be_bytes());
    bytes
}

/// A request for a frame of `epoch`.
pub fn request(epoch: Epoch, command: Command, body: &[u8]) -> Request {
    let mut full = [0; REQUEST_BODY_LEN];
    full[..body.len()].copy_from_slice(body);
    Request::new(command, Surb::from_bytes(&surb_bytes(epoch)), &full)
}

pub struct TestHop {
    secret: [u8; 32],
}

impl TestHop {
    pub fn new(secret: u8) -> Self {
        Self { secret: [secret; 32] }
    }

    /// Stands in for the KEM: `unique` plays the part of the ciphertext.
    fn derive<const N: usize>(&self, header: &[u8], label: &[u8]) -> [u8; N] {
        let mut out = [0; N];
        Hkdf::<Sha256>::new(Some(&header[..4]), &self.secret).expand(label, &mut out).unwrap();
        out
    }

    fn cipher(&self, header: &[u8], label: &[u8]) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(&self.derive::<32>(header, label).into())
    }

    fn seal_as(&self, hops_left: u8, epoch: Epoch, unique: u32, plaintext: &[u8]) -> Wire {
        let nonce = Nonce::<ChaCha20Poly1305>::default();
        let mut header = [0x5a; HEADER_LEN];
        header[..4].copy_from_slice(&unique.to_be_bytes());
        header[4] = hops_left;
        // The tag takes the place of the check zeros of the real cipher.
        let mut payload = [0; PAYLOAD_LEN];
        let (check, sealed) = payload.split_at_mut(PAYLOAD_CHECK_LEN);
        sealed.copy_from_slice(plaintext);
        let tag = self
            .cipher(&header, b"test payload")
            .encrypt_inout_detached(&nonce, &[], sealed.into())
            .unwrap();
        check.copy_from_slice(&tag);

        let mut prefix = [1, Kind::Mix as u8, 1, 0, 0, 0, 0, 0];
        prefix[4..].copy_from_slice(&epoch.get().to_be_bytes());
        let mac = self
            .cipher(&header, b"test header")
            .encrypt_inout_detached(
                &nonce,
                &[&prefix, &header[..MAC_AT]].concat(),
                (&mut [][..]).into(),
            )
            .unwrap();
        header[MAC_AT..HEADER_LAYER_LEN].copy_from_slice(&mac);
        let (dest, header, payload) = (NODE.as_bytes(), &header, &payload);
        Frame { kind: Kind::Mix, epoch, dest, header, payload }.to_bytes()
    }

    /// A frame this hop delivers.
    pub fn seal(&self, epoch: Epoch, unique: u32, plaintext: &[u8; REQUEST_LEN]) -> Wire {
        self.seal_as(0, epoch, unique, plaintext)
    }

    /// A frame this hop passes on to `NEXT_HOP`, with 1 to 3 layers to go.
    pub fn seal_transit(&self, epoch: Epoch, unique: u32, hops_left: u8) -> Wire {
        self.seal_as(hops_left, epoch, unique, &[0; REQUEST_LEN])
    }

    pub fn deposit(&self, epoch: Epoch, unique: u32, body: &[u8]) -> Wire {
        self.seal(epoch, unique, request(epoch, Command::Deposit, body).as_bytes())
    }

    /// A reply that this hop hands to the client `SURB_ID` on `SESSION`.
    pub fn seal_reply(&self, epoch: Epoch, unique: u32) -> Wire {
        self.seal_as(TO_CLIENT, epoch, unique, &[0x77; REQUEST_LEN])
    }
}

impl FrameOpener for TestHop {
    type Instructions = u8;

    fn open_header(&self, frame: &Frame<'_>) -> Result<Opened<u8>, AuthenticationFailed> {
        let nonce = Nonce::<ChaCha20Poly1305>::default();
        let tag = |bytes: &[u8]| Tag::<ChaCha20Poly1305>::try_from(bytes).unwrap();
        let header = frame.header;
        self.cipher(header, b"test header")
            .decrypt_inout_detached(
                &nonce,
                &[&frame.prefix(), &header[..MAC_AT]].concat(),
                (&mut [][..]).into(),
                &tag(&header[MAC_AT..HEADER_LAYER_LEN]),
            )
            .map_err(|_| AuthenticationFailed)?;
        let replay_tag = self.derive::<REPLAY_TAG_LEN>(header, b"test replay");
        Ok(Opened::new(frame.epoch, ReplayTag::new(replay_tag), header[4]))
    }

    fn open_payload(
        &self,
        hops_left: u8,
        frame: &Frame<'_>,
    ) -> Result<Action, AuthenticationFailed> {
        let action = if let Some(hops_left) = HopsLeft::new(hops_left.into()) {
            Action::Forward(Relay {
                next: NEXT_HOP,
                delay: HopDelay::from_millis(HOP_DELAY_MS).unwrap(),
                hops_left,
                header: Box::new(*frame.header),
                payload: Box::new(*frame.payload),
            })
        } else if hops_left == TO_CLIENT {
            Action::DeliverToClient {
                session: SESSION,
                surb_id: SURB_ID,
                payload: Box::new(*frame.payload),
            }
        } else {
            let (check, sealed) = frame.payload.split_at(PAYLOAD_CHECK_LEN);
            let mut plaintext = Plaintext::zeroed();
            plaintext.as_mut_bytes().copy_from_slice(sealed);
            self.cipher(frame.header, b"test payload")
                .decrypt_inout_detached(
                    &Nonce::<ChaCha20Poly1305>::default(),
                    &[],
                    plaintext.as_mut_bytes().as_mut_slice().into(),
                    &Tag::<ChaCha20Poly1305>::try_from(check).unwrap(),
                )
                .map_err(|_| AuthenticationFailed)?;
            Action::Deliver(plaintext)
        };
        Ok(action)
    }

    fn forget_before(&mut self, _: Epoch) {}
}

/// The same bytes at every call: tests that need two draws keep the generator.
pub fn rng() -> ChaCha20Rng {
    ChaCha20Rng::from_seed([42; 32])
}

/// Stands in for a file that outlives the node.
#[derive(Clone, Default)]
pub struct Log(Arc<Mutex<Vec<Epoch>>>);

impl Log {
    pub fn entries(&self) -> Vec<Epoch> {
        self.0.lock().unwrap().clone()
    }

    pub fn last(&self) -> Option<Epoch> {
        self.entries().last().copied()
    }
}

impl EpochLog for Log {
    fn record_opened(&mut self, newest: Epoch) -> Result<(), EpochLogUnavailable> {
        self.0.lock().unwrap().push(newest);
        Ok(())
    }
}

pub fn guard(capacity: usize) -> InMemoryReplayGuard {
    InMemoryReplayGuard::new(capacity.try_into().unwrap())
}

pub fn node_with<G: ReplayGuard>(guard: G, now: UnixTime) -> NodeIngress<TestHop, G, Log> {
    NodeIngress::new(NODE, TestHop::new(7), guard, Log::default(), EpochWindow::starting_at(now))
}

pub fn node_logging_to(
    log: Log,
    window: EpochWindow,
) -> NodeIngress<TestHop, InMemoryReplayGuard, Log> {
    NodeIngress::new(NODE, TestHop::new(7), guard(8), log, window)
}

pub fn node() -> NodeIngress<TestHop, InMemoryReplayGuard, Log> {
    node_with(guard(1_024), middle_of(NOW))
}

pub fn unhex(text: &str) -> Vec<u8> {
    let digits: String = text.split_whitespace().collect();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}
