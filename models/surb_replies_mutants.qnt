// -*- mode: Bluespec; -*-
//
// Mutation tests for surb_replies.qnt: each module injects one bug, and
// surb_replies.plan names the property that must catch it.

/// The keys stay after the first reply, so a gateway that repeats a DELIVER is
/// believed twice.
/// Must break P1_oneReplyPerSurb.
module m01_keysKept {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "keysKept").* from "./surb_replies"
}

/// A node restarts without its replay set and goes on with the open epochs
/// (trap D03).
/// Must break P1_noFrameOpensTwice.
module m02_restartKeepsEpoch {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "restartKeepsEpoch").* from "./surb_replies"
}

/// After a restart only the clock says which epochs were open (trap D14).
/// Must break P1_noFrameOpensTwice.
module m03_restartTrustsClock {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "restartTrustsClock").* from "./surb_replies"
}

/// The keys go only if the payload opens: an altered reply leaves them (D4).
/// Must break P2_keysGoAtFirstUse.
module m04_keysGoIfOpened {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "keysGoIfOpened").* from "./surb_replies"
}

/// Reply keys are saved with the queue and come back when the client restarts.
/// Must break P2_keysGoAtFirstUse.
module m05_keysOnDisk {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "keysOnDisk").* from "./surb_replies"
}

/// The 16 zeros are not checked: a gateway answers one request with the reply
/// to another.
/// Must break P3_replyMatchesRequest.
module m06_zerosUnchecked {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "zerosUnchecked").* from "./surb_replies"
}

/// The mailbox looks at the spent token before the slot: a retry gets REFUSED.
/// Must break P4_depositOnce.
module m07_tokenBeforeSlot {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "tokenBeforeSlot").* from "./surb_replies"
}

/// A retry finds its blob in the slot and spends a token all the same.
/// Must break P4_depositOnce.
module m08_retryPaysAgain {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "retryPaysAgain").* from "./surb_replies"
}

/// ACK_DELETE after an empty read too (trap M04).
/// Must break P5_deleteOnlyWhatWasRead.
module m09_ackAfterMiss {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "ackAfterMiss").* from "./surb_replies"
}

/// The last answer decides: a late MISS takes back a blob already read.
/// Must break P6_lateReplyIsHarmless.
module m10_lastAnswerWins {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "lastAnswerWins").* from "./surb_replies"
}

/// Original and retry both bring the blob, and both copies go to the ratchet.
/// Must break P6_lateReplyIsHarmless.
module m11_opensTwice {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "opensTwice").* from "./surb_replies"
}

/// The replay set goes at the end of the epoch, the key at the end of the window.
/// Must break P7_keyWithItsSet.
module m12_setGoesFirst {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "setGoesFirst").* from "./surb_replies"
}

/// A discard is answered with an error frame (trap M05).
/// Must break P8_discardsAreSilent.
module m13_errorFrame {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "errorFrame").* from "./surb_replies"
}

/// An unreadable reply triggers an immediate retry, outside the schedule.
/// Must break P8_discardsAreSilent.
module m14_retryAtOnce {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "retryAtOnce").* from "./surb_replies"
}

/// The mailbox runs the command, then finds that it cannot answer (D1, D2).
/// Must break P12_deadSurbRunsNothing.
module m15_runsBeforeChecking {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "runsBeforeChecking").* from "./surb_replies"
}

/// The client waits for a lost reply for ever.
/// Must break P11_everyRequestEnds.
module m16_neverRetries {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "neverRetries").* from "./surb_replies"
}

/// The retry is the same frame with the same SURB (SW-033): its tag is spent.
/// Must break P11_everyRequestEnds.
module m17_sameFrameAgain {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "sameFrameAgain").* from "./surb_replies"
}
