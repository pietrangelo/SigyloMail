// -*- mode: Bluespec; -*-
//
// Mutation tests for ratchet_secrecy.qnt: each module injects one bug, and
// ratchet_secrecy.plan names the property that must catch it.

/// Used message keys are kept.
/// Must break F_forwardSecrecy.
module m01_keepUsedMk {
  import ratchet_secrecy(VICTIM = "B", CLASS = "classical", MAX_STEP = 4, MSGS = 2, MUTANT = "keepUsedMk").* from "./ratchet_secrecy"
}

/// Alice reuses one ML-KEM key in every odd step.
/// Must break R_recovery.
module m02_ekReuse {
  import ratchet_secrecy(VICTIM = "A", CLASS = "quantum", MAX_STEP = 6, MSGS = 1, MUTANT = "ekReuse").* from "./ratchet_secrecy"
}

/// Each side reuses its X25519 ratchet key.
/// Must break R_recovery.
module m03_rReuse {
  import ratchet_secrecy(VICTIM = "B", CLASS = "kemBroken", MAX_STEP = 6, MSGS = 1, MUTANT = "rReuse").* from "./ratchet_secrecy"
}

/// Ratchet keys generated on receipt (Signal's default).
/// Must break R_recovery.
module m04_openOnReceipt {
  import ratchet_secrecy(VICTIM = "A", CLASS = "classical", MAX_STEP = 6, MSGS = 1, MUTANT = "openOnReceipt").* from "./ratchet_secrecy"
}

/// An even step may carry no KEM secret and is accepted.
/// Must break D_noDowngrade.
module m05_kemOptional {
  import ratchet_secrecy(VICTIM = "B", CLASS = "quantum", MAX_STEP = 4, MSGS = 1, MUTANT = "kemOptional").* from "./ratchet_secrecy"
}

/// The ML-KEM secrets are left out of the key schedule.
/// Must break H_hybrid.
module m06_noKemInRoot {
  import ratchet_secrecy(VICTIM = "B", CLASS = "quantum", MAX_STEP = 3, MSGS = 1, MUTANT = "noKemInRoot").* from "./ratchet_secrecy"
}

/// Alice's recovery day counted from the acceptance of the even step, not from the making of its ek.
/// Must break RD_recoveryDay.
module m07_recoveryFromCompletion {
  import ratchet_secrecy(VICTIM = "A", CLASS = "classical", MAX_STEP = 4, MSGS = 1, MUTANT = "recoveryFromCompletion").* from "./ratchet_secrecy"
}

/// The root key of the step before is kept beside the new one.
/// Must break F_forwardSecrecy.
module m08_keepOldRoot {
  import ratchet_secrecy(VICTIM = "A", CLASS = "classical", MAX_STEP = 4, MSGS = 2, MUTANT = "keepOldRoot").* from "./ratchet_secrecy"
}

/// SS_s is made and recorded, but the root step of s >= 2 does not use it.
/// Must break R_recovery.
module m09_kemUnused {
  import ratchet_secrecy(VICTIM = "A", CLASS = "quantum", MAX_STEP = 6, MSGS = 1, MUTANT = "kemUnused").* from "./ratchet_secrecy"
}
