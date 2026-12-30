// -*- mode: Bluespec; -*-
//
// Mutation tests for invitation.qnt: each module injects one bug, and
// invitation.plan names the property that must catch it.

/// A pending contact can be written to.
/// Must break P1_noContentBeforeComparison.
module m01_pendingWrites {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "pendingWrites").* from "./invitation"
}

/// The confirmation of one user also confirms the other side.
/// Must break P1_noContentBeforeComparison.
module m02_confirmsBothSides {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "confirmsBothSides").* from "./invitation"
}

/// The safety code covers the identity keys only (trap D15).
/// Must break P2_sameCodeSameRoots.
module m03_codeOverIdentity {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "codeOverIdentity").* from "./invitation"
}

/// The flows start from the day of the slot of the reply (trap D17).
/// Must break P2_sameCodeSameRoots.
module m04_rootsFromSlot {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "rootsFromSlot").* from "./invitation"
}

/// The session is saved, then a crash comes before the invitation is marked as
/// consumed (SW-138).
/// Must break P3_oneSessionPerSide.
module m05_splitAcceptance {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "splitAcceptance").* from "./invitation"
}

/// Closing the contact also deletes the record that the invitation was answered,
/// so a second scan runs a second handshake.
/// Must break P3_oneSessionPerSide.
module m06_closingForgets {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "closingForgets").* from "./invitation"
}

/// A reply that is not valid ends the invitation.
/// Must break P4_invalidConsumesNothing.
module m07_invalidConsumes {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "invalidConsumes").* from "./invitation"
}

/// The card has only the hash of the keys (trap D18).
/// Must break P5_invIsNotEnough.
module m08_cardWithoutConf {
  import invitation(MODE = "inPerson", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "cardWithoutConf").* from "./invitation"
}

/// In person, a reply that completes the handshake is not checked against the card.
/// Must break P5_invIsNotEnough.
module m09_cardIgnored {
  import invitation(MODE = "inPerson", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "cardIgnored").* from "./invitation"
}

/// A second, different card replaces the first instead of cancelling.
/// Must break P5_twoCardsNoSession.
module m10_lastCardWins {
  import invitation(MODE = "inPerson", LIFE = 3, EXTRA = Set("card"),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "lastCardWins").* from "./invitation"
}

/// The reply leaves before it is saved: after a crash there is a second one.
/// Must break P6_noFalseNotice.
module m11_sentBeforeSaved {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "sentBeforeSaved").* from "./invitation"
}

/// After a REFUSED the reply is a new handshake.
/// Must break P6_noFalseNotice.
module m12_newHandshakePerSlot {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "newHandshakePerSlot").* from "./invitation"
}

/// Every reply found after acceptance gives a notice.
/// Must break P6_noFalseNotice.
module m13_noDigest {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "noDigest").* from "./invitation"
}

/// A restart makes a new card.
/// Must break P6_noFalseNotice.
module m14_newCardAfterCrash {
  import invitation(MODE = "inPerson", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "newCardAfterCrash").* from "./invitation"
}

/// Alice reads the replies before she has scanned the card.
/// Must break P6_noFalseNotice.
module m15_readsBeforeScan {
  import invitation(MODE = "inPerson", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "readsBeforeScan").* from "./invitation"
}

/// A pending contact has no end.
/// Must break P7_pendingEnds.
module m16_pendingForever {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "pendingForever").* from "./invitation"
}

/// Alice reads only the slots of the current day.
/// Must break P6_contactCompletes.
module m17_onlyToday {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "onlyToday").* from "./invitation"
}

/// Alice reads only n = 0.
/// Must break P6_contactCompletes.
module m18_onlyFirstSlot {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "onlyFirstSlot").* from "./invitation"
}

/// Bruno does nothing after a REFUSED.
/// Must break P6_contactCompletes.
module m19_stopsAtRefused {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "stopsAtRefused").* from "./invitation"
}

/// Bruno stops at the first OK, and that mailbox hides the blob.
/// Must break P6_contactCompletes.
module m20_oneOkIsEnough {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(1), LATE = false, MUTANT = "oneOkIsEnough").* from "./invitation"
}

/// After acceptance the block goes on instead of the marker.
/// Must break P8_noBlockAfterAcceptance.
module m21_blockForever {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "blockForever").* from "./invitation"
}

/// A different message after acceptance gives no notice.
/// Must break P9_differentMessageNoticed.
module m22_silentAfterAcceptance {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "silentAfterAcceptance").* from "./invitation"
}

/// The walk after a REFUSED goes past the expiry day.
/// Must break P10_replySlotInTime.
module m23_slotAfterExpiry {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "slotAfterExpiry").* from "./invitation"
}

/// A different card cancels an invitation already accepted.
/// Must break P11_acceptanceStays.
module m24_cardCancelsAccepted {
  import invitation(MODE = "inPerson", LIFE = 3, EXTRA = Set("card"),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "cardCancelsAccepted").* from "./invitation"
}

/// Bruno closes the session if no deposit was confirmed by the end of the day
/// after expiry.
/// Must break P12_noOneSidedClosing.
module m25_closesUnanswered {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "closesUnanswered").* from "./invitation"
}

/// A reply whose blob expires unread is not deposited again.
/// Must break P6_contactCompletes.
module m26_neverRepeats {
  import invitation(MODE = "remote", LIFE = 29, EXTRA = Set(),
    FAULTS = 1, AWAY = 16, HIDES = Set(), LATE = false, MUTANT = "neverRepeats").* from "./invitation"
}

/// A crash forgets the scanned card, and a different one counts as the first.
/// Must break P5_twoCardsNoSession.
module m27_cardNotSaved {
  import invitation(MODE = "inPerson", LIFE = 3, EXTRA = Set("card"),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "cardNotSaved").* from "./invitation"
}

/// The ACK_DELETE leaves as soon as the blob is opened, while the other replica can
/// still be written: garbage in one makes Alice delete the reply in the other.
/// Must break P6_contactCompletes.
module m28_acksAtOnce {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "acksAtOnce").* from "./invitation"
}
