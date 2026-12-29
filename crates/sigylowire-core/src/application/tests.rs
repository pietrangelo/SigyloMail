//! The in-memory replay guard. The node's pipeline is tested in `tests/ingress.rs`.
#![allow(clippy::unwrap_used)]

use super::{InMemoryReplayGuard, ReplayGuard};
use crate::core::{Epoch, REPLAY_TAG_LEN, ReplayError, ReplayTag};

const E: Epoch = Epoch::new(10);

fn tag(byte: u8) -> ReplayTag {
    ReplayTag::new([byte; REPLAY_TAG_LEN])
}

fn guard(capacity: usize) -> InMemoryReplayGuard {
    InMemoryReplayGuard::new(capacity.try_into().unwrap())
}

#[test]
fn a_tag_is_fresh_once_per_epoch() {
    let mut guard = guard(8);
    assert_eq!(guard.register(E, tag(1)), Ok(()));
    assert_eq!(guard.register(E, tag(2)), Ok(()));
    assert_eq!(guard.register(E, tag(1)), Err(ReplayError::Replayed));
    assert_eq!(guard.register(Epoch::new(11), tag(1)), Ok(()));
}

mod adversary {
    use super::*;

    /// SW-041 (trappola A02).
    #[test]
    fn a_full_epoch_refuses_new_tags_and_forgets_none() {
        let mut guard = guard(2);
        guard.register(E, tag(1)).unwrap();
        guard.register(E, tag(2)).unwrap();
        assert_eq!(guard.register(E, tag(3)), Err(ReplayError::Full));
        assert_eq!(guard.register(E, tag(1)), Err(ReplayError::Replayed));
        assert_eq!(guard.register(Epoch::new(11), tag(3)), Ok(()));
    }

    #[test]
    fn a_forgotten_epoch_stays_closed_and_later_ones_keep_their_tags() {
        let mut guard = guard(8);
        guard.register(E, tag(1)).unwrap();
        guard.register(Epoch::new(11), tag(1)).unwrap();
        assert_eq!(guard.remembered(), 2);
        guard.forget_before(Epoch::new(11));
        guard.forget_before(E);
        assert_eq!(guard.register(E, tag(1)), Err(ReplayError::EpochClosed));
        assert_eq!(guard.register(Epoch::new(11), tag(1)), Err(ReplayError::Replayed));
        assert_eq!(guard.remembered(), 1);
    }
}
