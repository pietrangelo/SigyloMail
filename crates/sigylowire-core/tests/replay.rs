//! Epoch window and in-memory replay guard.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

mod support;

use sigylowire_core::{
    Epoch, EpochWindow, REPLAY_TAG_LEN, ReplayError, ReplayGuard, ReplayTag, UnixTime,
};
use support::guard;

const E: Epoch = Epoch::new(10);

fn tag(byte: u8) -> ReplayTag {
    ReplayTag::new([byte; REPLAY_TAG_LEN])
}

/// Second `offset` of epoch 10. Epochs last 3,600 seconds.
fn time(offset: i64) -> UnixTime {
    UnixTime::from_seconds(36_000_u64.checked_add_signed(offset).unwrap())
}

fn accepted_by(window: &EpochWindow) -> Vec<u32> {
    (0..20).filter(|e| window.accepts(Epoch::new(*e))).collect()
}

#[test]
fn time_maps_to_epochs_at_the_boundary() {
    assert_eq!(Epoch::containing(time(-1)), Epoch::new(9));
    assert_eq!(Epoch::containing(time(0)), E);
    assert_eq!(Epoch::containing(UnixTime::from_seconds(u64::MAX)), Epoch::new(u32::MAX));
}

#[test]
fn senders_move_to_the_next_epoch_ten_minutes_early() {
    assert_eq!(Epoch::for_sending(time(-601)), Epoch::new(9));
    assert_eq!(Epoch::for_sending(time(-600)), E);
}

/// SW-020.
#[test]
fn an_epoch_is_accepted_from_15_minutes_before_to_15_minutes_after() {
    let at = |offset| accepted_by(&EpochWindow::starting_at(time(offset)));
    assert_eq!(at(-901), [9]);
    assert_eq!(at(-900), [9, 10]);
    assert_eq!(at(899), [9, 10]);
    assert_eq!(at(900), [10]);
}

/// SW-021. Every second of two epochs, client and node each up to 120 s off, and
/// a round trip of up to 1,200 s.
#[test]
fn a_frame_sent_by_the_rule_is_accepted_for_the_whole_round_trip() {
    for sent in 0..7_200 {
        for client_error in [-120, 0, 120] {
            let epoch = Epoch::for_sending(time(sent + client_error));
            for (trip, node_error) in [(0, -120), (0, 120), (1_200, -120), (1_200, 120)] {
                let node = EpochWindow::starting_at(time(sent + trip + node_error));
                assert!(node.accepts(epoch), "sent {sent}, {client_error}, {trip}, {node_error}");
            }
        }
    }
}

#[test]
fn a_clock_moved_back_does_not_reopen_old_epochs() {
    let mut window = EpochWindow::starting_at(time(0));
    window.advance_to(time(7_200));
    window.advance_to(time(-7_200));
    assert_eq!(accepted_by(&window), [11, 12]);
    assert_eq!(window.oldest(), Epoch::new(11));
}

#[test]
fn the_window_saturates_at_both_ends_of_time() {
    assert_eq!(accepted_by(&EpochWindow::starting_at(UnixTime::from_seconds(0))), [0]);
    let last = EpochWindow::starting_at(UnixTime::from_seconds(u64::MAX));
    assert!(last.accepts(Epoch::new(u32::MAX)));
    assert!(!last.accepts(Epoch::new(0)));
}

/// SW-042 (trappola D03). Neither the stored epoch nor those open by the clock.
#[test]
fn restarting_refuses_the_stored_epoch_and_every_open_one() {
    let first_accepted = |stored, offset| {
        let mut window = EpochWindow::resuming_after(Epoch::new(stored), time(offset));
        assert!(accepted_by(&window).is_empty());
        window.advance_to(time(2_699));
        assert!(!window.accepts(E));
        window.oldest()
    };
    assert_eq!(first_accepted(10, 0), Epoch::new(11));
    assert_eq!(first_accepted(3, 0), Epoch::new(11));
    assert_eq!(first_accepted(10, -36_000), Epoch::new(11));
}

#[test]
fn a_tag_is_fresh_once_per_epoch() {
    let mut guard = guard(8);
    assert_eq!(guard.register(E, tag(1)), Ok(()));
    assert_eq!(guard.register(E, tag(2)), Ok(()));
    assert_eq!(guard.register(E, tag(1)), Err(ReplayError::Replayed));
    assert_eq!(guard.register(Epoch::new(11), tag(1)), Ok(()));
}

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
