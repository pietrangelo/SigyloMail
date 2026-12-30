// -*- mode: Bluespec; -*-
//
// Mutation tests for ratchet.qnt: each module injects one bug someone could
// write, and ratchet.plan names the property that must catch it.

/// The tag is not verified before committing.
/// Must break agreement.
module m01_noTag {
  import ratchet(CAP = 6, WIN = 4, TOTAL = 8, LIFE = 2, RATE = 2, INV_LIFE = 4, MAX_DAY = 8, MAX_SENDS = 8,
    ROLLBACK = "none", LOSSY = true, INJECT = true, MUTANT = "noTag").* from "./ratchet"
}

/// fresh = H(mk, rnd) without the plaintext (earlier design); a crash repeats rnd.
/// Must break oneUse.
module m02_freshRndOnly {
  import ratchet(CAP = 6, WIN = 4, TOTAL = 8, LIFE = 2, RATE = 2, INV_LIFE = 4, MAX_DAY = 8, MAX_SENDS = 8,
    ROLLBACK = "none", LOSSY = true, INJECT = true, MUTANT = "freshRndOnly").* from "./ratchet"
}

/// A skipped key is kept after it opens its message.
/// Must break atMostOnce.
module m03_keepUsedKey {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 3, INV_LIFE = 9, MAX_DAY = 3, MAX_SENDS = 4,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "keepUsedKey").* from "./ratchet"
}

/// A message refused by its tag leaves the candidate state committed.
/// Must break unchangedOnFailure.
module m04_dirtyFailure {
  import ratchet(CAP = 6, WIN = 4, TOTAL = 8, LIFE = 2, RATE = 2, INV_LIFE = 4, MAX_DAY = 8, MAX_SENDS = 8,
    ROLLBACK = "none", LOSSY = true, INJECT = true, MUTANT = "dirtyFailure").* from "./ratchet"
}

/// `pn <= 2000` is not checked at parse (SW-116: the limit before deriving).
/// Must break boundedCost.
module m05_noPnBound {
  import ratchet(CAP = 6, WIN = 4, TOTAL = 8, LIFE = 2, RATE = 2, INV_LIFE = 4, MAX_DAY = 8, MAX_SENDS = 8,
    ROLLBACK = "none", LOSSY = true, INJECT = true, MUTANT = "noPnBound").* from "./ratchet"
}

/// No skipping: only the next position is accepted.
/// Must break liveness.
module m06_noSkip {
  import ratchet(CAP = 6, WIN = 4, TOTAL = 8, LIFE = 2, RATE = 2, INV_LIFE = 4, MAX_DAY = 8, MAX_SENDS = 8,
    ROLLBACK = "none", LOSSY = true, INJECT = true, MUTANT = "noSkip").* from "./ratchet"
}

/// At the cap the last envelope is not deposited again (earlier design).
/// Must break liveness.
module m07_noRedeposit {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 1, INV_LIFE = 6, MAX_DAY = 10, MAX_SENDS = 6,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "noRedeposit").* from "./ratchet"
}

/// Windows of half the size (256 for 512).
/// Must break windowKeepsLive.
module m08_smallWindow {
  import ratchet(CAP = 6, WIN = 4, TOTAL = 8, LIFE = 2, RATE = 2, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "smallWindow").* from "./ratchet"
}

/// A duplicate is reported as diverged.
/// Must break noFalseAlarm.
module m09_duplicateAsDiverged {
  import ratchet(CAP = 6, WIN = 4, TOTAL = 8, LIFE = 2, RATE = 2, INV_LIFE = 4, MAX_DAY = 8, MAX_SENDS = 8,
    ROLLBACK = "none", LOSSY = true, INJECT = true, MUTANT = "duplicateAsDiverged").* from "./ratchet"
}

/// SW-120 without the digests of closed steps (earlier design).
/// Must break forkSurfaces.
module m10_noClosedDigests {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "noClosedDigests").* from "./ratchet"
}

/// A duplicate of the current step does not ask for the last envelope (earlier design).
/// Must break liveness.
module m11_noDueRepeat {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "noDueRepeat").* from "./ratchet"
}

/// Position 1999 does not ask for a reply: a client without mail never answers.
/// Must break liveness.
module m12_noDueSend {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 1, INV_LIFE = 6, MAX_DAY = 10, MAX_SENDS = 6,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "noDueSend").* from "./ratchet"
}

/// The request is saved although our next step is open (earlier design).
/// Must break replyDue.
module m13_dueWhenOpen {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "dueWhenOpen").* from "./ratchet"
}

/// A duplicate of a closed step asks for a repeat.
/// Must break replyDue.
module m14_dueForClosed {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "dueForClosed").* from "./ratchet"
}

/// The request is not in the saved state: a crash loses it.
/// Must break replyDue.
module m15_dueNotSaved {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 1, INV_LIFE = 6, MAX_DAY = 10, MAX_SENDS = 6,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "dueNotSaved").* from "./ratchet"
}

/// The day of the last repeat is not checked: a full step answers every duplicate.
/// Must break repeatOnce.
module m16_noDailyLimit {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "noDailyLimit").* from "./ratchet"
}

/// The total of skipped keys has no limit.
/// Must break keysBounded.
module m17_noEvict {
  import ratchet(CAP = 6, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "noEvict").* from "./ratchet"
}

/// Beyond the total the newest keys are deleted.
/// Must break windowKeepsLive.
module m18_evictHighest {
  import ratchet(CAP = 6, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "evictHighest").* from "./ratchet"
}

/// Skipped keys never expire.
/// Must break keysBounded.
module m19_keysForever {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "keysForever").* from "./ratchet"
}

/// Skipped keys expire before the blobs they open.
/// Must break windowKeepsLive.
module m20_keysEarly {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "keysEarly").* from "./ratchet"
}

/// Closed steps are forgotten before their blobs expire.
/// Must break windowKeepsLive.
module m21_digestsEarly {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "digestsEarly").* from "./ratchet"
}

/// `pn` below the position of the chain is accepted.
/// Must break forkSurfaces.
module m22_noPnPosition {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "noPnPosition").* from "./ratchet"
}

/// The new day runs while a send is in progress: the commit brings back deleted keys.
/// Must break keysBounded.
module m23_tickWhileBusy {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "tickWhileBusy").* from "./ratchet"
}

/// Windows of twice the size (1024 for 512).
/// Must break windowsBounded.
module m24_wideWindow {
  import ratchet(CAP = 6, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "wideWindow").* from "./ratchet"
}

/// Closed steps never expire.
/// Must break closedBounded.
module m25_digestsForever {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "digestsForever").* from "./ratchet"
}

/// Envelope 0 is kept after step 1.
/// Must break envelopesDeleted.
module m26_keepEnv0 {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "keepEnv0").* from "./ratchet"
}

/// The last envelope is kept after a message of the next step.
/// Must break envelopesDeleted.
module m27_keepLast {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "keepLast").* from "./ratchet"
}

/// Envelope 0 is repeated after the expiry day.
/// Must break replyInTime.
module m28_lateRepeat {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 3, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "lateRepeat").* from "./ratchet"
}

/// Bruno opens step 0 after the expiry day.
/// Must break replyInTime.
module m29_lateReply {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 3, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "lateReply").* from "./ratchet"
}

/// The keys of the invitation are never deleted: not at expiry, nor at the first valid reply.
/// Must break invitationDeleted.
module m30_invForever {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 3, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "invForever").* from "./ratchet"
}

/// Step r + 2 is derived without checking that we opened step r + 1.
/// Must break openedInOrder.
module m31_noOpenedCheck {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "noOpenedCheck").* from "./ratchet"
}

/// The envelope leaves before the state is saved.
/// Must break savedFirst.
module m32_leaveBeforeCommit {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "leaveBeforeCommit").* from "./ratchet"
}

/// The keys of the invitation are deleted at the end of the expiry day, a day too early.
/// Must break windowKeepsLive.
module m33_invEarly {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 3, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "invEarly").* from "./ratchet"
}

/// A party taken back does not run the new day: its expired keys come back.
/// Must break keysBounded.
module m34_oldDay {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "oldDay").* from "./ratchet"
}
