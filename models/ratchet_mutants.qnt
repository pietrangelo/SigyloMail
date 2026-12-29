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

/// fresh = H(mk, rnd) without the plaintext (design v1); a crash repeats rnd.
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

/// `pn <= 2000` is not checked at parse (SW-074: the limit before deriving).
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

/// At the cap the last envelope is not deposited again (design v1).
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

/// Rule 2 without the digests of closed steps (design v2).
/// Must break forkSurfaces.
module m10_noClosedDigests {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "noClosedDigests").* from "./ratchet"
}

/// No reply due: a client without mail never answers a peer at the cap (design v2).
/// Must break liveness.
module m11_noReplyDue {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "noReplyDue").* from "./ratchet"
}
