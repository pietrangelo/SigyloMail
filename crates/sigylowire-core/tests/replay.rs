//! Epoch window and in-memory replay guard.
#![allow(clippy::unwrap_used)]

mod support;

use sigylowire_core::{Epoch, EpochWindow, REPLAY_TAG_LEN, ReplayError, ReplayGuard, ReplayTag};
use support::guard;

const E: Epoch = Epoch::new(10);

fn tag(byte: u8) -> ReplayTag {
    ReplayTag::new([byte; REPLAY_TAG_LEN])
}

fn accepted_by(window: &EpochWindow) -> Vec<u32> {
    (0..20).filter(|e| window.accepts(Epoch::new(*e))).collect()
}

#[test]
fn unix_time_maps_to_epochs_at_the_boundary() {
    assert_eq!(Epoch::from_unix_seconds(3_599), Some(Epoch::new(0)));
    assert_eq!(Epoch::from_unix_seconds(3_600), Some(Epoch::new(1)));
    assert_eq!(Epoch::from_unix_seconds(u64::MAX), None);
}

#[test]
fn the_window_tolerates_one_epoch_of_skew_each_way() {
    assert_eq!(accepted_by(&EpochWindow::starting_at(E)), [9, 10, 11]);
}

#[test]
fn a_clock_moved_back_does_not_reopen_old_epochs() {
    let mut window = EpochWindow::starting_at(E);
    window.advance_to(Epoch::new(12));
    window.advance_to(Epoch::new(5));
    assert_eq!(accepted_by(&window), [11, 12, 13]);
    assert_eq!(window.oldest(), Epoch::new(11));
}

#[test]
fn the_window_saturates_at_both_ends_of_time() {
    let first = EpochWindow::starting_at(Epoch::new(0));
    assert_eq!(accepted_by(&first), [0, 1]);
    let last = EpochWindow::starting_at(Epoch::new(u32::MAX));
    assert!(last.accepts(Epoch::new(u32::MAX)));
    assert!(!last.accepts(Epoch::new(0)));
}

/// Trappola D03. Before the restart the node could already have accepted 9, 10 and 11.
#[test]
fn restarting_without_history_refuses_every_epoch_already_exposed() {
    let mut window = EpochWindow::resuming_without_history(E);
    assert!(accepted_by(&window).is_empty());
    window.advance_to(Epoch::new(11));
    assert_eq!(accepted_by(&window), [12]);
    window.advance_to(Epoch::new(13));
    assert_eq!(accepted_by(&window), [12, 13, 14]);
}

#[test]
fn a_tag_is_fresh_once_per_epoch() {
    let mut guard = guard(8);
    assert_eq!(guard.register(E, tag(1)), Ok(()));
    assert_eq!(guard.register(E, tag(2)), Ok(()));
    assert_eq!(guard.register(E, tag(1)), Err(ReplayError::Replayed));
    assert_eq!(guard.register(Epoch::new(11), tag(1)), Ok(()));
}

/// Trappola A02.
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
    guard.forget_before(Epoch::new(11));
    guard.forget_before(E);
    assert_eq!(guard.register(E, tag(1)), Err(ReplayError::EpochClosed));
    assert_eq!(guard.register(Epoch::new(11), tag(1)), Err(ReplayError::Replayed));
    assert_eq!(guard.remembered(), 1);
}
