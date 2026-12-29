//! Shared fixtures. `TestHop` is a test adapter, not a protocol proposal, and it
//! is not post-quantum: it composes HKDF-SHA256 and ChaCha20-Poly1305 so that
//! tampering is caught by real authentication, not by a stub that agrees with
//! the test. Like Sphinx, it authenticates the header at every hop and the body
//! only at the delivering one.
//!
//! Test routing field: unique (4) | role (1) | filler | header MAC (16).
#![allow(dead_code, clippy::unwrap_used, clippy::indexing_slicing)]

use std::time::Duration;

use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{AeadInOut, Nonce, Tag},
};
use hkdf::Hkdf;
use sha2::Sha256;
use sigylowire_core::{
    Action, AuthenticationFailed, BLOCK_LEN, BODY_LEN, Command, Epoch, EpochWindow, FRAME_LEN,
    Forward, Frame, FrameOpener, HopId, InMemoryReplayGuard, NodeIngress, Opened, PaddedBlock,
    REPLAY_TAG_LEN, ROUTING_LEN, ReplayTag, encode_request,
};

pub const NOW: Epoch = Epoch::new(1_000);
pub const NEXT_HOP: HopId = HopId::new([9; 32]);
const MAC_AT: usize = ROUTING_LEN - 16;
const DELIVER: u8 = 0;
const FORWARD: u8 = 1;

pub type Wire = Box<[u8; FRAME_LEN]>;

pub struct TestHop {
    secret: [u8; 32],
}

impl TestHop {
    pub fn new(secret: u8) -> Self {
        Self { secret: [secret; 32] }
    }

    /// Unique per frame and per epoch: both go into the salt.
    fn derive<const N: usize>(&self, epoch: Epoch, routing: &[u8], label: &[u8]) -> [u8; N] {
        let mut salt = epoch.get().to_be_bytes().to_vec();
        salt.extend_from_slice(&routing[..4]);
        let mut out = [0; N];
        Hkdf::<Sha256>::new(Some(&salt), &self.secret).expand(label, &mut out).unwrap();
        out
    }

    fn cipher(&self, epoch: Epoch, routing: &[u8], label: &[u8]) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(&self.derive::<32>(epoch, routing, label).into())
    }

    fn seal_as(&self, role: u8, epoch: Epoch, unique: u32, block: &PaddedBlock) -> Wire {
        let nonce = Nonce::<ChaCha20Poly1305>::default();
        let mut routing = [0x5a; ROUTING_LEN];
        routing[..4].copy_from_slice(&unique.to_be_bytes());
        routing[4] = role;
        let mac = self
            .cipher(epoch, &routing, b"test header")
            .encrypt_inout_detached(&nonce, &routing[..MAC_AT], (&mut [][..]).into())
            .unwrap();
        routing[MAC_AT..].copy_from_slice(&mac);
        let mut body = [0; BODY_LEN];
        body[..BLOCK_LEN].copy_from_slice(block.as_bytes());
        let tag = self
            .cipher(epoch, &routing, b"test body")
            .encrypt_inout_detached(&nonce, &[], (&mut body[..BLOCK_LEN]).into())
            .unwrap();
        body[BLOCK_LEN..].copy_from_slice(&tag);
        Frame { epoch, routing: &routing, body: &body }.to_bytes()
    }

    /// A frame this hop delivers.
    pub fn seal(&self, epoch: Epoch, unique: u32, block: &PaddedBlock) -> Wire {
        self.seal_as(DELIVER, epoch, unique, block)
    }

    /// A frame this hop passes on to `NEXT_HOP`.
    pub fn seal_transit(&self, epoch: Epoch, unique: u32) -> Wire {
        self.seal_as(FORWARD, epoch, unique, &PaddedBlock::pad(b"opaque").unwrap())
    }

    pub fn request(&self, epoch: Epoch, unique: u32, payload: &[u8]) -> Wire {
        self.seal(epoch, unique, &encode_request(Command::Deposit, payload).unwrap())
    }
}

impl FrameOpener for TestHop {
    fn open(&self, frame: &Frame<'_>) -> Result<Opened, AuthenticationFailed> {
        let nonce = Nonce::<ChaCha20Poly1305>::default();
        let tag = |bytes: &[u8]| Tag::<ChaCha20Poly1305>::try_from(bytes).unwrap();
        let (epoch, routing) = (frame.epoch, frame.routing);
        self.cipher(epoch, routing, b"test header")
            .decrypt_inout_detached(
                &nonce,
                &routing[..MAC_AT],
                (&mut [][..]).into(),
                &tag(&routing[MAC_AT..]),
            )
            .map_err(|_| AuthenticationFailed)?;
        let action = if routing[4] == FORWARD {
            Action::Forward(Forward {
                next: NEXT_HOP,
                delay: Duration::from_millis(250),
                wire: frame.to_bytes(),
            })
        } else {
            let mut block = PaddedBlock::zeroed();
            block.as_mut_bytes().copy_from_slice(&frame.body[..BLOCK_LEN]);
            self.cipher(epoch, routing, b"test body")
                .decrypt_inout_detached(
                    &nonce,
                    &[],
                    block.as_mut_bytes().as_mut_slice().into(),
                    &tag(&frame.body[BLOCK_LEN..]),
                )
                .map_err(|_| AuthenticationFailed)?;
            Action::Deliver(block)
        };
        let replay_tag = self.derive::<REPLAY_TAG_LEN>(epoch, routing, b"test replay");
        Ok(Opened { replay_tag: ReplayTag::new(replay_tag), action })
    }
}

pub fn guard(capacity: usize) -> InMemoryReplayGuard {
    InMemoryReplayGuard::new(capacity.try_into().unwrap())
}

pub fn node() -> NodeIngress<TestHop, InMemoryReplayGuard> {
    NodeIngress::new(TestHop::new(7), guard(1_024), EpochWindow::starting_at(NOW))
}

pub fn unhex(text: &str) -> Vec<u8> {
    let digits: String = text.split_whitespace().collect();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}
