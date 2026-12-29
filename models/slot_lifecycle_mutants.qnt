// -*- mode: Bluespec; -*-
//
// One module per bug that slot_lifecycle.qnt must catch. The property named in
// each comment has to fail; if it does not, it no longer says what it claims.

/// A spent token still pays for a free slot.
/// Must break tokenSpentOnce.
module slot_mutant_spends_twice {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "no_spent_check").* from "./slot_lifecycle"
}

/// The set of spent tokens is dropped at midnight, while SW-023 still accepts
/// the day before.
/// Must break tokenSpentOnce.
module slot_mutant_spent_forgotten {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "spent_forgotten_early").* from "./slot_lifecycle"
}

/// A repeated DEPOSIT answered OK also burns its token.
/// Must break tokenSpentOnce.
module slot_mutant_retry_pays {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "retry_pays").* from "./slot_lifecycle"
}

/// The spent token is checked before the slot (the order 8.1 warns about).
/// Must break retryIsOk.
module slot_mutant_token_first {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "token_before_slot").* from "./slot_lifecycle"
}

/// A full archive refuses before looking at the slot.
/// Must break retryIsOk.
module slot_mutant_full_first {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "full_before_slot").* from "./slot_lifecycle"
}

/// A deleted slot answers REFUSED instead of OK.
/// Must break retryIsOk.
module slot_mutant_deleted_refuses {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "deleted_refuses").* from "./slot_lifecycle"
}

/// Deletion forgets the slot: a late DEPOSIT writes it again.
/// Must break writtenOnce.
module slot_mutant_no_marker {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "no_marker").* from "./slot_lifecycle"
}

/// Last write wins on an occupied slot.
/// Must break writtenOnce.
module slot_mutant_overwrite {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "overwrite").* from "./slot_lifecycle"
}

/// The mailbox trusts the `slot_id` and does not recompute it from the
/// preimages: an outsider deletes unread mail.
/// Must break deletedOnlyIfOpened.
module slot_mutant_no_cap_check {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "no_cap_check").* from "./slot_lifecycle"
}

/// ACK_DELETE after every FETCH, also a MISS (M04).
/// Must break deletedOnlyIfOpened.
module slot_mutant_ack_after_miss {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "acks_after_miss").* from "./slot_lifecycle"
}

/// The sender sends, then saves (D06): after a crash another blob takes the
/// same slot and ratchet step.
/// Must break oneBlobPerSlot.
module slot_mutant_save_late {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "saves_after_sending").* from "./slot_lifecycle"
}

/// ACK_DELETE acts at once (M11).
/// Must break withdrawalHourHidden.
module slot_mutant_delete_now {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "deletes_at_once").* from "./slot_lifecycle"
}

/// DEPOSIT treats a slot waiting for midnight as already deleted: another blob
/// gets OK instead of REFUSED, and the contact learns the hour.
/// Must break withdrawalHourHidden.
module slot_mutant_pending_deleted {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "pending_as_deleted").* from "./slot_lifecycle"
}

/// ACK_DELETE leaves a marker on a slot never written: free memory for anyone.
/// Must break emptyAckStoresNothing.
module slot_mutant_marks_empty {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "marks_empty_slot").* from "./slot_lifecycle"
}

/// The recipient trusts slots and ignores `msg_id`.
/// Must break deliveredAtMostOnce.
module slot_mutant_no_dedup {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "no_msg_id_check").* from "./slot_lifecycle"
}

/// The recipient drops a `msg_id` 15 days after opening it, as SW-073 does for
/// incomplete messages; a copy in a later slot is still readable.
/// Must break deliveredAtMostOnce.
module slot_mutant_forgets_msg_id {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "forgets_msg_id").* from "./slot_lifecycle"
}

/// The recipient advances the ratchet, crashes, and never stores the text.
/// Must break openedIsDelivered.
module slot_mutant_split_open {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "opens_then_stores").* from "./slot_lifecycle"
}

/// The sender goes 4 past the first unconfirmed slot.
/// Must break senderWindow and lookAheadReachesAll.
module slot_mutant_window_4 {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "window_of_4").* from "./slot_lifecycle"
}

/// A blob expires at the start of `slot_day + 14`.
/// Must break confirmedIsReadable.
module slot_mutant_expires_early {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "expires_early").* from "./slot_lifecycle"
}

/// The mailbox accepts today and yesterday, but not tomorrow in the last 120 s.
/// Must break honestDayAccepted.
module slot_mutant_no_tolerance {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "no_day_tolerance").* from "./slot_lifecycle"
}

/// The recipient goes on from the last slot it read: a blob that lands late in
/// a hole is never fetched. Must break lookAheadReachesAll.
module slot_mutant_skips_holes {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "skips_holes").* from "./slot_lifecycle"
}
