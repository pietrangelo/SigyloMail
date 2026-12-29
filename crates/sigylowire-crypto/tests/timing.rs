//! How long one frame keeps a node busy. A measurement, not a check: run it with
//! `cargo test --release -p sigylowire-crypto --test timing -- --ignored --nocapture`.
#![allow(clippy::unwrap_used)]

mod support;

use std::{hint::black_box, time::Instant};

use sigylowire_core::{Epoch, EpochKeys, Frame, FrameOpener, ReplayError, ReplayGuard, ReplayTag};
use sigylowire_crypto::PostQuantumSuite;
use sigylowire_mix::{HopPosition, LayerOpener};
use support::{NOW, id, journey, private_key, rng};

/// Costs nothing, so that only the cryptography is measured.
struct AcceptAll;

impl ReplayGuard for AcceptAll {
    fn register(&mut self, _: Epoch, _: ReplayTag) -> Result<(), ReplayError> {
        Ok(())
    }

    fn forget_before(&mut self, _: Epoch) {}
}

#[test]
#[ignore = "prints a time and checks nothing"]
fn time_to_open_one_frame() {
    const FRAMES: u32 = 5_000;
    for (position, wire) in HopPosition::ALL.into_iter().zip(journey(&mut rng())) {
        let mut opener = LayerOpener::new(PostQuantumSuite, id(position), position);
        opener.install_key(NOW, private_key(position)).unwrap();
        let frame = Frame::parse(&wire[..]).unwrap();
        let start = Instant::now();
        for _ in 0..FRAMES {
            let opened = opener.open_header(black_box(&frame)).unwrap();
            let instructions = opened.accept(&mut AcceptAll).unwrap();
            assert!(black_box(opener.open_payload(instructions, &frame)).is_ok());
        }
        println!("{position:?}: {:?} per frame", start.elapsed() / FRAMES);
    }
}
