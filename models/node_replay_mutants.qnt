// -*- mode: Bluespec; -*-
//
// Mutation tests for node_replay.qnt: each module injects one bug that someone
// could plausibly write, and the plan requires the property named next to it to
// fail. A mutant that survives means that the property no longer says what it
// claims.

/// `resuming_after` that ignores the log and trusts the clock (D14).
/// Must break atMostOnce.
module node_replay_clockOnlyResume {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "clockOnlyResume").* from "./node_replay"
}

/// `resuming_after` that trusts the log alone. No replay: the log covers every
/// accepted frame. But the epochs open by the clock are not excluded (SW-042).
/// Must break resumesAfterTheClock.
module node_replay_logOnlyResume {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "logOnlyResume").* from "./node_replay"
}

/// A restart that forgets that the tags were only in memory (D03).
/// Must break atMostOnce.
module node_replay_resumeOpen {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "resumeOpen").* from "./node_replay"
}

/// `recorded` set before the write is known to have worked: after an error the
/// next frame goes through without a log.
/// Must break loggedBeforeAcceptance.
module node_replay_marksBeforeWriting {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "marksBeforeWriting").* from "./node_replay"
}

/// A failed write of the log is ignored.
/// Must break loggedBeforeAcceptance.
module node_replay_ignoresLogError {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "ignoresLogError").* from "./node_replay"
}

/// The log gets the epoch of the frame, not the highest one open.
/// Must break loggedBeforeAcceptance.
module node_replay_logsFrameEpoch {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "logsFrameEpoch").* from "./node_replay"
}

/// The log is written after the tag is registered: a failed write burns the tag.
/// Must break refusalBurnsNothing.
module node_replay_logAfterTag {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "logAfterTag").* from "./node_replay"
}

/// The log is written before the header is opened: anyone can write to disk.
/// Must break forgedChangesNothing.
module node_replay_logBeforeAuth {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "logBeforeAuth").* from "./node_replay"
}

/// The tag is registered before the header is authenticated (D01).
/// Must break forgedChangesNothing.
module node_replay_tagBeforeAuth {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "tagBeforeAuth").* from "./node_replay"
}

/// A full set is emptied to make room (A02).
/// Must break nothingEvicted.
module node_replay_evictsWhenFull {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "evictsWhenFull").* from "./node_replay"
}

/// `>` in place of `>=` in the check of the capacity.
/// Must break capacityHolds.
module node_replay_oneTooMany {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "oneTooMany").* from "./node_replay"
}

/// Closing an epoch destroys the keys and leaves the tags (SW-022).
/// Must break noTagsWithoutKey.
module node_replay_keepsOldTags {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "keepsOldTags").* from "./node_replay"
}

/// Closing an epoch destroys the tags and leaves the keys (SW-022).
/// Must break noKeyWithoutTags.
module node_replay_keepsOldKeys {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "keepsOldKeys").* from "./node_replay"
}

/// `install_key` leaves the check of the epoch to the opener.
/// Must break noKeyOfAClosedEpoch.
module node_replay_installUnchecked {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "installUnchecked").* from "./node_replay"
}

/// `install_key` judges the epoch by the window of the last call, not by the
/// time of this one.
/// Must break noKeyOfAClosedEpoch.
module node_replay_installThenAdvance {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "installThenAdvance").* from "./node_replay"
}

/// `advance_to` without the two `max`: a clock set back reopens epochs.
/// Must break windowNeverMovesBack.
module node_replay_followsClock {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "followsClock").* from "./node_replay"
}

/// A tolerance of more than half an epoch.
/// Must break atMostTwoEpochs.
module node_replay_wideTolerance {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "wideTolerance").* from "./node_replay"
}

/// Senders that change epoch exactly on the hour.
/// Must break roundTripFits.
module node_replay_noLead {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "noLead").* from "./node_replay"
}

/// One capacity for all the epochs together (SW-041).
/// Must break fullOnlyWhenFull.
module node_replay_globalCapacity {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "globalCapacity").* from "./node_replay"
}

/// A restart that skips one epoch more than it must.
/// Must break resumesAfterTheClock.
module node_replay_resumesLate {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "resumesLate").* from "./node_replay"
}
