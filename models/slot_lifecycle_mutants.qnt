// -*- mode: Bluespec; -*-
//
// One module per bug that slot_lifecycle.qnt must catch. The property named in
// each comment has to fail; if it does not, it no longer says what it claims.

/// A spent token still pays for a free slot.
/// Must break tokenSpentOnce.
module slot_mutant_spends_twice {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "no_spent_check").* from "./slot_lifecycle"
}

/// The set of spent tokens is dropped at midnight, while SW-023 still accepts
/// the day before.
/// Must break tokenSpentOnce.
module slot_mutant_spent_forgotten {
  import slot_lifecycle(MSGS = 2, MAX_N = 2, SKEW = 240, LIARS = Set(),
    MUTANT = "spent_forgotten_early").* from "./slot_lifecycle"
}

/// A repeated DEPOSIT answered OK also burns its token.
/// Must break tokenSpentOnce.
module slot_mutant_retry_pays {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "retry_pays").* from "./slot_lifecycle"
}

/// The spent token is checked before the slot (the order 8.1 warns about).
/// Must break retryIsOk.
module slot_mutant_token_first {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "token_before_slot").* from "./slot_lifecycle"
}

/// A full mailbox refuses before looking at the slot: the other reading of the
/// 8.1 table.
/// Must break retryIsOk.
module slot_mutant_full_first {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "full_before_slot").* from "./slot_lifecycle"
}

/// A deleted slot answers REFUSED instead of OK.
/// Must break retryIsOk.
module slot_mutant_deleted_refuses {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "deleted_refuses").* from "./slot_lifecycle"
}

/// Deletion forgets the slot: a repeated DEPOSIT is REFUSED after its last day.
/// Must break retryIsOk.
module slot_mutant_no_marker {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "no_marker").* from "./slot_lifecycle"
}

/// Last write wins on an occupied slot.
/// Must break writtenOnce.
module slot_mutant_overwrite {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "overwrite").* from "./slot_lifecycle"
}

/// The mailbox trusts the `slot_id` and does not recompute it from the
/// preimages: an outsider deletes unread mail.
/// Must break deletedOnlyIfOpened.
module slot_mutant_no_cap_check {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "no_cap_check").* from "./slot_lifecycle"
}

/// ACK_DELETE after every FETCH, also a MISS (M04).
/// Must break deletedOnlyIfOpened.
module slot_mutant_ack_after_miss {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "acks_after_miss").* from "./slot_lifecycle"
}

/// The sender sends, then saves (D06): after a crash another blob takes the
/// same slot and ratchet step.
/// Must break oneBlobPerSlot.
module slot_mutant_save_late {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "saves_after_sending").* from "./slot_lifecycle"
}

/// ACK_DELETE acts at once (M11).
/// Must break withdrawalHourHidden.
module slot_mutant_delete_now {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "deletes_at_once").* from "./slot_lifecycle"
}

/// DEPOSIT treats a slot waiting for midnight as already deleted: another blob
/// gets OK instead of REFUSED, and the contact learns the hour.
/// Must break withdrawalHourHidden.
module slot_mutant_pending_deleted {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "pending_as_deleted").* from "./slot_lifecycle"
}

/// ACK_DELETE leaves a marker on a slot never written: free memory for anyone.
/// Must break emptyAckStoresNothing.
module slot_mutant_marks_empty {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, SKEW = 240, LIARS = Set(),
    MUTANT = "marks_empty_slot").* from "./slot_lifecycle"
}

/// The recipient trusts slots and ignores `msg_id`.
/// Must break deliveredAtMostOnce.
module slot_mutant_no_dedup {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, SKEW = 240, LIARS = Set(),
    MUTANT = "no_msg_id_check").* from "./slot_lifecycle"
}

/// The recipient drops a `msg_id` 15 days after opening it, as SW-073 does for
/// incomplete messages; a copy in a later slot is still readable.
/// Must break deliveredAtMostOnce.
module slot_mutant_forgets_msg_id {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, SKEW = 240, LIARS = Set(),
    MUTANT = "forgets_msg_id").* from "./slot_lifecycle"
}

/// The recipient advances the ratchet, crashes, and never stores the text.
/// Must break openedIsDelivered.
module slot_mutant_split_open {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, SKEW = 240, LIARS = Set(),
    MUTANT = "opens_then_stores").* from "./slot_lifecycle"
}

/// The sender goes 4 past the first unconfirmed slot.
/// Must break lookAheadReachesAll.
module slot_mutant_window_4 {
  import slot_lifecycle(MSGS = 5, MAX_N = 5, SKEW = 240, LIARS = Set(),
    MUTANT = "window_of_4").* from "./slot_lifecycle"
}

/// A blob expires at the start of `slot_day + 14`.
/// Must break confirmedIsReadable.
module slot_mutant_expires_early {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, SKEW = 240, LIARS = Set(),
    MUTANT = "expires_early").* from "./slot_lifecycle"
}

/// The mailbox accepts today and yesterday, but not tomorrow in the last 120 s.
/// Must break acceptedWhenSent.
module slot_mutant_no_tolerance {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "no_day_tolerance").* from "./slot_lifecycle"
}

/// The recipient goes on from the last slot it read: a blob that lands late in
/// a hole is never fetched. Must break lookAheadReachesAll.
module slot_mutant_skips_holes {
  import slot_lifecycle(MSGS = 5, MAX_N = 5, SKEW = 240, LIARS = Set(),
    MUTANT = "skips_holes").* from "./slot_lifecycle"
}

/// ACK_DELETE goes only to the replica that was read.
/// Must break bothReplicasAcked.
module slot_mutant_ack_one {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "acks_one_replica").* from "./slot_lifecycle"
}

/// The scheduled ACKs are not on disk: a crash forgets them.
/// Must break bothReplicasAcked.
module slot_mutant_acks_in_memory {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "acks_in_memory").* from "./slot_lifecycle"
}

/// The sender stops both DEPOSITs at the first OK.
/// Must break bothReplicasDeposited.
module slot_mutant_one_ok {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "stops_after_one_ok").* from "./slot_lifecycle"
}

/// A blob expires at the start of `slot_day + 16`.
/// Must break expiredIsGone.
module slot_mutant_expires_late {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, SKEW = 240, LIARS = Set(),
    MUTANT = "expires_late").* from "./slot_lifecycle"
}

/// The text before SW-061 waited: the ACK leaves while its slot can still be
/// written, and a withheld replica dates it (M16).
/// Must break withdrawalHourHidden.
module slot_mutant_ack_same_day {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, SKEW = 240, LIARS = Set(),
    MUTANT = "acks_same_day").* from "./slot_lifecycle"
}

/// `slot_id` does not cover `slot_day` (before SW-054): the contact declares
/// today for an old slot.
/// Must break writtenInItsDays, expiredIsGone and writtenOnce.
module slot_mutant_day_unbound {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, SKEW = 240, LIARS = Set(),
    MUTANT = "day_unbound").* from "./slot_lifecycle"
}

/// The day is checked before the slot (before SW-065): a retry that crosses the
/// last midnight is REFUSED for a blob written.
/// Must break retryIsOk.
module slot_mutant_day_first {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, SKEW = 240, LIARS = Set(),
    MUTANT = "day_before_slot").* from "./slot_lifecycle"
}

/// Only 120 s for the next day: enough for one clock, not for two.
/// Must break acceptedWhenSent.
module slot_mutant_tolerance_120 {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "tolerance_120").* from "./slot_lifecycle"
}

/// Both OKs are needed to confirm a slot: one mailbox down stops the flow.
/// Must break oneReplicaSuffices.
module slot_mutant_both_oks {
  import slot_lifecycle(MSGS = 5, MAX_N = 5, SKEW = 240, LIARS = Set(),
    MUTANT = "needs_both_oks").* from "./slot_lifecycle"
}

/// The sender repeats a message with no last day: a copy is opened after the
/// recipient has forgotten the `msg_id`.
/// Must break deliveredAtMostOnce.
module slot_mutant_resends_forever {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, SKEW = 240, LIARS = Set(),
    MUTANT = "resends_forever").* from "./slot_lifecycle"
}

/// A message is sent again every day until its confirmation comes.
/// Must break copiesWait.
module slot_mutant_resends_daily {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, SKEW = 240, LIARS = Set(),
    MUTANT = "resends_daily").* from "./slot_lifecycle"
}

/// The recipient leaves a day after one counter without a blob, so a hole at n = 0
/// hides the rest.
/// Must break holesArePassed.
module slot_mutant_ends_at_hole {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, SKEW = 240, LIARS = Set((0, 0)),
    MUTANT = "ends_at_a_hole").* from "./slot_lifecycle"
}

/// Four counters without a blob end the walk even with an opened one among them.
/// Must break holesArePassed.
module slot_mutant_opened_in_row {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, SKEW = 240, LIARS = Set((0, 0)),
    MUTANT = "opened_in_the_row").* from "./slot_lifecycle"
}

/// The walk goes on while both loss warnings are on, and an outage uses up its only
/// reads.
/// Must break outageKeepsDays.
module slot_mutant_ignores_warning {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, SKEW = 240, LIARS = Set((0, 0)),
    MUTANT = "ignores_warning").* from "./slot_lifecycle"
}

/// A warning about one gateway pauses the closing reads of the whole client (an
/// earlier text of SW-089): that gateway chooses when they leave.
/// Must break onlyOutagesPause.
module slot_mutant_pauses_on_one_gateway {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, SKEW = 240, LIARS = Set((0, 0)),
    MUTANT = "pauses_on_one_gateway").* from "./slot_lifecycle"
}

/// A warning about one mailbox pauses the closing reads too (an earlier text of
/// SW-089): a mailbox silent for good stops them until the blobs expire.
/// Must break onlyOutagesPause.
module slot_mutant_pauses_on_mailbox {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, SKEW = 240, LIARS = Set((0, 0)),
    MUTANT = "pauses_on_mailbox").* from "./slot_lifecycle"
}

/// Losses count from the first day (an earlier text of SW-089): an
/// outage finishes a day before its closing.
/// Must break outageKeepsDays.
module slot_mutant_counts_from_first_day {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, SKEW = 240, LIARS = Set((0, 0)),
    MUTANT = "counts_from_first_day").* from "./slot_lifecycle"
}

/// A closing FETCH without a response is sent again, as SW-088 does for the other
/// commands.
/// Must break oneClosingFetch and lossLooksLikeMiss.
module slot_mutant_repeats_lost {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, SKEW = 240, LIARS = Set((0, 0)),
    MUTANT = "repeats_lost").* from "./slot_lifecycle"
}

/// Which closing FETCHes have left is not on disk: a crash sends them again.
/// Must break oneClosingFetch.
module slot_mutant_closings_in_memory {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, SKEW = 240, LIARS = Set((0, 0)),
    MUTANT = "closings_in_memory").* from "./slot_lifecycle"
}

/// The walk ends as soon as the fourth MISS arrives: only a lost one makes it wait.
/// Must break lossLooksLikeMiss.
module slot_mutant_miss_ends_wait {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, SKEW = 240, LIARS = Set((0, 0)),
    MUTANT = "miss_ends_wait").* from "./slot_lifecycle"
}

/// The second replica is read when the first has answered, or after 40 minutes: its
/// mailbox learns whether that response was lost.
/// Must break lossLooksLikeMiss.
module slot_mutant_second_waits {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, SKEW = 240, LIARS = Set((0, 0)),
    MUTANT = "second_waits_for_first").* from "./slot_lifecycle"
}

/// A day closes from its second day, while a DEPOSIT can still fill a slot.
/// Must break closingIsFinal.
module slot_mutant_closes_early {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, SKEW = 240, LIARS = Set((0, 0)),
    MUTANT = "closes_early").* from "./slot_lifecycle"
}
