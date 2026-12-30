// -*- mode: Bluespec; -*-
//
// Mutation tests for surb_replies.qnt: each module injects one bug, and
// surb_replies.plan names the property that must catch it.

/// The keys stay after the first response, so a gateway that repeats a DELIVER
/// is believed twice.
/// Must break P1_oneReplyPerSurb.
module m01_keysKept {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "keysKept").* from "./surb_replies"
}

/// A node restarts without its replay set and goes on with the open epochs
/// (trap D03).
/// Must break P1_noFrameOpensTwice.
module m02_restartKeepsEpoch {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "restartKeepsEpoch").* from "./surb_replies"
}

/// After a restart only the clock says which epochs were open (trap D14).
/// Must break P1_noFrameOpensTwice.
module m03_restartTrustsClock {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "restartTrustsClock").* from "./surb_replies"
}

/// The clock steps back while the node runs, and the window follows it.
/// Must break P1_noFrameOpensTwice.
module m04_windowFollowsClock {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "windowFollowsClock").* from "./surb_replies"
}

/// The keys go only if the payload opens: an altered response leaves them.
/// Must break P2_keysGoAtFirstUse.
module m05_keysGoIfOpened {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "keysGoIfOpened").* from "./surb_replies"
}

/// Reply keys are saved with the queue and come back when the client restarts.
/// Must break P2_keysGoAtFirstUse.
module m06_keysOnDisk {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "keysOnDisk").* from "./surb_replies"
}

/// The 16 zeros are not checked: a response that did not open is believed.
/// Must break P3_outcomeIsTheMailbox.
module m07_zerosUnchecked {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "zerosUnchecked").* from "./surb_replies"
}

/// A response with first byte 0x80 counts as a REFUSED (SW-037).
/// Must break P3_outcomeIsTheMailbox.
module m08_malformedIsRefused {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "malformedIsRefused").* from "./surb_replies"
}

/// The mailbox looks at the spent token before the slot: a retry gets REFUSED.
/// Must break P4_depositOnce.
module m09_tokenBeforeSlot {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "tokenBeforeSlot").* from "./surb_replies"
}

/// A retry finds its blob in the slot and spends a token all the same.
/// Must break P4_depositOnce.
module m10_retryPaysAgain {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "retryPaysAgain").* from "./surb_replies"
}

/// A retry encrypts the message again: other bytes, REFUSED (SW-052).
/// Must break P4_depositOnce.
module m11_encryptsAgain {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "encryptsAgain").* from "./surb_replies"
}

/// ACK_DELETE after an empty read too (trap M04).
/// Must break P5_deleteOnlyWhatWasRead.
module m12_ackAfterMiss {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "ackAfterMiss").* from "./surb_replies"
}

/// The last answer decides: a late REFUSED undoes an OK.
/// Must break P6_okIsFinal.
module m13_refusedUndoesOk {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(1), MUTANT = "refusedUndoesOk").* from "./surb_replies"
}

/// The replay set goes at the end of the epoch, the key at the end of the window.
/// Must break P7_keyWithItsSet.
module m14_setGoesFirst {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "setGoesFirst").* from "./surb_replies"
}

/// Closed epochs keep their key and their set.
/// Must break P7_keyWithItsSet.
module m15_keepsOldEpochs {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "keepsOldEpochs").* from "./surb_replies"
}

/// A discard is answered with an error frame (trap M05).
/// Must break P8_discardsAreSilent.
module m16_errorFrame {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "errorFrame").* from "./surb_replies"
}

/// Closing the contact also deletes its scheduled and sent commands.
/// Must break P9_closingStopsNothing.
module m17_closingDropsJobs {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "closingDropsJobs").* from "./surb_replies"
}

/// The mailbox writes its own current epoch on the response.
/// Must break P10_replyKeepsEpoch.
module m18_replyTakesCurrentEpoch {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "replyTakesCurrentEpoch").* from "./surb_replies"
}

/// The mailbox runs the command, then finds that it cannot answer (SW-047).
/// Must break P12_deadSurbRunsNothing.
module m19_runsBeforeChecking {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "runsBeforeChecking").* from "./surb_replies"
}

/// The mailbox checks the epoch of the SURB, not its first hop (SW-047).
/// Must break P12_deadSurbRunsNothing.
module m20_hopUnchecked {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "hopUnchecked").* from "./surb_replies"
}

/// The client waits for a lost response for ever.
/// Must break P11_everyRequestEnds.
module m21_neverRetries {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "neverRetries").* from "./surb_replies"
}

/// The retry is the same frame with the same SURB (SW-033): its tag is spent.
/// Must break P11_everyRequestEnds.
module m22_sameFrameAgain {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "sameFrameAgain").* from "./surb_replies"
}

/// A counter read once is never read again, answer or not (SW-088).
/// Must break P11_everyRequestEnds.
module m23_readsOnce {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "readsOnce").* from "./surb_replies"
}

/// The mailbox looks at the day before the slot (before SW-065): a retry that
/// crosses the last midnight is REFUSED for a blob already written.
/// Must break P4_depositOnce.
module m24_dayBeforeSlot {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(1), MUTANT = "dayBeforeSlot").* from "./surb_replies"
}

/// A response that comes after the blob was opened is used like the first.
/// Must break P13_nothingChangesOnceOpened.
module m25_lateAnswersCount {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "lateAnswersCount").* from "./surb_replies"
}
