// -*- mode: Bluespec; -*-
//
// E2E session, RFC 0003 (rfcs/0003-e2e-session.md): what a passive adversary
// learns from one copy of one party's state. Claims 6-9 of section 11, the
// recovery table and the recovery day. The counters are in ratchet.qnt.
//
// The run is the honest alternation of steps; messages within a step are sent
// and opened in any order, late ones through skipped keys. At any moment the
// adversary copies the state of VICTIM once, then sees every envelope. Keys
// are terms; the adversary derives:
//   DH_s      if X25519 is broken, or it holds priv R_s or priv R_{s-1}
//             (R_{-1} = PK_A, held by Alice with the invitation);
//   SS_s      (s even >= 2) if ML-KEM is broken, or it holds the seed of ek_{s-1};
//   SS_0      if ML-KEM is broken, or it holds the seed of ek_A;
//   RK_h      from DH1-3 and SS_0 (oob_secret assumed known: the worst case);
//   RK_s      if it holds RK_s, or RK_{s-1} and ikm_s;  CK_s,0 from RK_{s-1} and ikm_s;
//   mk_{s,n}  from CK_{s,j} with j <= n, or a stored skipped key.
// Left out: active adversaries, a second copy, rollback, bytes, the roots of the
// flows and their RESEED (section 12), IK_B, EK_B and oob_secret on Bruno's disk
// before step 0, the expiry of skipped keys. The recovery day is checked as an
// order of events, not as a date: a copy on that same day stays ambiguous. Bounded:
// MAX_STEP steps of MSGS messages; the limits 512, 2048 and 1024 of SW-126 are
// left out. Differences from the RFC, both on the safe side: opening a step is an
// action of its own, while SW-114 does it in the transaction of the first send,
// so the adversary can also copy a state that never reaches the disk; and the
// recovery table is extended to Alice before her first reply, as if the
// invitation were her step -1, open. Symbolic: it says nothing about the
// strength of X25519, ML-KEM or HKDF, only about who can combine what.
module ratchet_secrecy {
  /// "A" or "B": whose state is copied.
  const VICTIM: str
  /// "classical" (nothing broken), "quantum" (X25519 broken), "kemBroken" (ML-KEM broken).
  const CLASS: str
  /// Highest step of a run.
  const MAX_STEP: int
  /// Messages per step.
  const MSGS: int
  const MUTANT: str

  type Fact = { kind: str, s: int, n: int }
  type Msg = (int, int)

  pure def sender(st: int): str = if (st % 2 == 0) "B" else "A"
  pure def F(k: str, st: int, n: int): Fact = { kind: k, s: st, n: n }

  var opened: int                 // highest step opened (-1: none)
  var recvd: int                  // highest step whose first message was opened (-1: none)
  var sentN: int -> int           // messages sent per step
  var got: Set[Msg]               // messages opened
  var copied: bool
  var copyK: Set[Fact]
  var copyL: int                  // the victim's latest step at the copy
  var copyCurrent: bool           // its sending chain was open at the copy
  var openedAtCopy: Set[Msg]
  var copyOpened: int             // `opened` at the copy
  var copyRecvd: int              // `recvd` at the copy
  var kemSteps: Set[int]          // steps whose key schedule took a fresh KEM secret

  /// Highest step <= upto with the given parity, or -10.
  pure def lastOf(parity: int, upto: int): int =
    (-2).to(MAX_STEP).fold(-10, (acc, x) => if (x <= upto and (x + 2) % 2 == parity and x > acc) x else acc)

  pure def pos(g: Set[Msg], st: int): int = g.fold(0, (acc, m) => if (m._1 == st and m._2 + 1 > acc) m._2 + 1 else acc)

  /// What party P holds on disk.
  pure def holdings(P: str, op: int, rv: int, sn: int -> int, g: Set[Msg]): (Set[Fact], int, bool) =
    val sPar = if (P == "A") 1 else 0
    val rP = lastOf(1 - sPar, rv)
    val sP0 = lastOf(sPar, op)
    // Alice before any reply: her "step -1" is the invitation, open.
    val sP = if (P == "A" and rv < 0) -1 else sP0
    val current = sP > rP and sP >= -1
    val L = if (sP > rP) sP else rP
    val rootF = if (L >= 0) Set(F("root", L, 0)).union(if (MUTANT == "keepOldRoot") Set(F("root", L - 1, 0)) else Set()) else Set()
    val invF = if (P == "A" and rv < 0) Set(F("invA", -1, 0)) else Set()
    // Mutant openOnReceipt: R_{s} and ek_s generated when s-1 arrives.
    val early = MUTANT == "openOnReceipt" and not(current) and rP >= -1 and rv >= 0
    val sendF =
      if (current and sP >= 0)
        Set(F("priv", sP, 0), F("chain", sP, sn.get(sP)))
          .union(if (P == "A") Set(F("seed", sP, 0)) else Set())
      else if (early)
        Set(F("priv", rP + 1, 0)).union(if (P == "A") Set(F("seed", rP + 1, 0)) else Set())
      else Set()
    val recvF = if (rP >= 0) Set(F("chain", rP, pos(g, rP))) else Set()
    val steps = 0.to(MAX_STEP).filter(x => x <= rP and (x + 2) % 2 == 1 - sPar)
    val skippedF = steps.fold(Set(), (acc, x) =>
      acc.union(0.to(MSGS - 1).filter(n => n < sn.get(x)
        and (MUTANT == "keepUsedMk" or not(g.contains((x, n))))
        and (x < rP or n < pos(g, rP))).map(n => F("mk", x, n))))
    (rootF.union(invF).union(sendF).union(recvF).union(skippedF), L, current)

  pure def has(K: Set[Fact], k: str, st: int): bool = K.exists(f => f.kind == k and f.s == st)
  pure def privKnown(K: Set[Fact], st: int): bool =
    if (st == -1) has(K, "invA", -1)
    else has(K, "priv", st) or (MUTANT == "rReuse" and K.exists(f => f.kind == "priv" and (f.s + 2) % 2 == (st + 2) % 2))
  pure def dhKnown(K: Set[Fact], st: int): bool = CLASS == "quantum" or privKnown(K, st) or privKnown(K, st - 1)
  pure def ssKnown(K: Set[Fact], ks: Set[int], st: int): bool = or {
    CLASS == "kemBroken",
    not(ks.contains(st)),     // no KEM secret in this step (only reachable in mutants)
    st == 0 and has(K, "invA", -1),
    st >= 2 and has(K, "seed", st - 1),
    st >= 2 and MUTANT == "kemUnused",
    st >= 2 and MUTANT == "ekReuse" and K.exists(f => f.kind == "seed"),
  }
  pure def ikmKnown(K: Set[Fact], ks: Set[int], st: int): bool =
    dhKnown(K, st) and (st % 2 == 1 or st == 0 or ssKnown(K, ks, st))
  pure def hsKnown(K: Set[Fact], ks: Set[int]): bool =
    (CLASS == "quantum" or has(K, "invA", -1)) and ssKnown(K, ks, 0)

  /// RK_{st} derivable.
  pure def rootKnown(K: Set[Fact], ks: Set[int], st: int): bool =
    range(0, MAX_STEP + 1).foldl(hsKnown(K, ks), (acc, i) =>
      if (i > st) acc else has(K, "root", i) or (acc and ikmKnown(K, ks, i)))

  pure def msgKnown(K: Set[Fact], ks: Set[int], m: Msg): bool = or {
    rootKnown(K, ks, m._1 - 1) and ikmKnown(K, ks, m._1),
    K.exists(f => f.kind == "chain" and f.s == m._1 and f.n <= m._2),
    K.contains(F("mk", m._1, m._2)),
  }

  /// The exact step at which secrecy returns, relative to the victim's latest step.
  pure def bound(v: str, c: str, current: bool): int =
    if (v == "A") {
      if (c == "quantum") { if (current) 3 else 2 } else { if (current) 2 else 1 }
    } else { if (current) 2 else 1 }

  pure def sentMsgs(sn: int -> int): Set[Msg] =
    tuples(0.to(MAX_STEP), 0.to(MSGS - 1)).filter(m => m._2 < sn.get(m._1))

  action init = all {
    opened' = -1, recvd' = -1, sentN' = 0.to(MAX_STEP).mapBy(x => 0), got' = Set(),
    copied' = false, copyK' = Set(), copyL' = -10, copyCurrent' = false, openedAtCopy' = Set(),
    copyOpened' = -10, copyRecvd' = -10,
    kemSteps' = if (MUTANT == "noKemInRoot") Set() else Set(0),
  }

  action unchangedCopy = all {
    copied' = copied, copyK' = copyK, copyL' = copyL, copyCurrent' = copyCurrent, openedAtCopy' = openedAtCopy,
    copyOpened' = copyOpened, copyRecvd' = copyRecvd,
  }

  /// The sender of the next step opens it (it has received the previous one).
  action openStep = all {
    opened < MAX_STEP, recvd == opened,
    nondet withKem = Set(true, MUTANT != "kemOptional").oneOf()
    all {
      opened' = opened + 1, recvd' = recvd, sentN' = sentN, got' = got,
      kemSteps' = if (MUTANT != "noKemInRoot" and (opened + 1) % 2 == 0 and (withKem or opened + 1 == 0)) kemSteps.union(Set(opened + 1)) else kemSteps,
      unchangedCopy,
    },
  }

  /// A message in the newest step, or in the one before if its sender has not
  /// received the newest step yet.
  action sendMsg = {
    val stepsOk = Set(opened, opened - 1).filter(x => x >= 0 and (x == opened or recvd < opened))
    all {
      stepsOk.size() > 0,
      nondet x = stepsOk.oneOf()
      all {
        sentN.get(x) < MSGS,
        sentN' = sentN.set(x, sentN.get(x) + 1),
        opened' = opened, recvd' = recvd, got' = got, kemSteps' = kemSteps, unchangedCopy,
      },
    }
  }

  action openMsg = {
    val ready = sentMsgs(sentN).filter(m => not(got.contains(m)) and m._1 <= recvd + 1)
    all {
      ready.size() > 0,
      nondet m = ready.oneOf()
      all {
        got' = got.union(Set(m)),
        recvd' = if (m._1 > recvd) m._1 else recvd,
        opened' = opened, sentN' = sentN, kemSteps' = kemSteps, unchangedCopy,
      },
    }
  }

  action copy = all {
    not(copied),
    {
      val h = holdings(VICTIM, opened, recvd, sentN, got)
      all {
        copied' = true, copyK' = h._1, copyL' = h._2, copyCurrent' = h._3, openedAtCopy' = got,
        copyOpened' = opened, copyRecvd' = recvd,
        opened' = opened, recvd' = recvd, sentN' = sentN, got' = got, kemSteps' = kemSteps,
      }
    },
  }

  action step = any { openStep, sendMsg, openMsg, copy }

  /// Claim 6, SW-076: forward secrecy: nothing opened before the copy is derivable from it.
  val F_forwardSecrecy: bool = copied implies openedAtCopy.forall(m => not(msgKnown(copyK, kemSteps, m)))

  /// Claim 7 (table of section 11, L as defined there): from step copyL + bound on, every message is secret again.
  val R_recovery: bool = copied implies sentMsgs(sentN).forall(m =>
    m._1 >= copyL + bound(VICTIM, CLASS, copyCurrent) implies not(msgKnown(copyK, kemSteps, m)))

  /// SW-129, recovery day. S: for Alice the last even step she accepted, for Bruno the
  /// last even step he opened. If the KEM material of S was created after the
  /// copy (Alice: ek_{S-1} made at the opening of S-1; Bruno: S opened), the day
  /// claims recovery, so every message of step >= S must be secret.
  /// Mutant recoveryFromCompletion: Alice counts the day S was accepted.
  pure def recoveryStep(v: str, op: int, rv: int): int = if (v == "A") lastOf(0, rv) else lastOf(0, op)
  val RD_recoveryDay: bool = {
    val rs = recoveryStep(VICTIM, opened, recvd)
    val isAfter =
      if (VICTIM == "B") rs > copyOpened
      else if (MUTANT == "recoveryFromCompletion") rs > copyRecvd
      else rs - 1 > copyOpened
    val claimed = copied and rs >= 0 and isAfter
    claimed implies sentMsgs(sentN).forall(m => m._1 >= rs implies not(msgKnown(copyK, kemSteps, m)))
  }

  /// Tightness: a message one step before the bound is derivable (violations are witnesses).
  val W_tightCurrent: bool = not(copied and copyCurrent and sentMsgs(sentN).exists(m =>
    m._1 == copyL + bound(VICTIM, CLASS, true) - 1 and msgKnown(copyK, kemSteps, m)))
  val W_tightIdle: bool = not(copied and not(copyCurrent) and sentMsgs(sentN).exists(m =>
    m._1 == copyL + bound(VICTIM, CLASS, false) - 1 and msgKnown(copyK, kemSteps, m)))

  /// Claim 8, section 12 of RFC 0001: with no copy, one broken primitive reveals nothing.
  val H_hybrid: bool = sentMsgs(sentN).forall(m => not(msgKnown(Set(), kemSteps, m)))

  /// Claim 9, SW-070: no downgrade: every even step has a KEM secret, and each step
  /// descends from the root before it, so from all of them. It checks only
  /// that the secret is recorded (kemSteps), not that the derivation uses it: that
  /// is for R_recovery and H_hybrid (mutants kemUnused and noKemInRoot).
  val D_noDowngrade: bool = 0.to(MAX_STEP).forall(x => x <= recvd implies (kemSteps.contains(x) or kemSteps.contains(x - 1)))

  val all_properties: bool = and { F_forwardSecrecy, R_recovery, H_hybrid, D_noDowngrade, RD_recoveryDay }

  /// The recovery day claims something in some run (so RD_recoveryDay is not vacuous).
  val W_recoveryDayClaimed: bool = {
    val rs = recoveryStep(VICTIM, opened, recvd)
    val isAfter = if (VICTIM == "B") rs > copyOpened else rs - 1 > copyOpened
    val reached = copied and rs >= 2 and isAfter and sentMsgs(sentN).exists(m => m._1 >= rs)
    not(reached)
  }
  /// A message opened before the copy exists (so F_forwardSecrecy is not vacuous).
  val W_openedBeforeCopy: bool = not(copied and openedAtCopy.size() >= 3)
}

module secAclassical { import ratchet_secrecy(VICTIM = "A", CLASS = "classical", MAX_STEP = 6, MSGS = 2, MUTANT = "none").* }
module secAquantum   { import ratchet_secrecy(VICTIM = "A", CLASS = "quantum",   MAX_STEP = 6, MSGS = 2, MUTANT = "none").* }
module secAkem       { import ratchet_secrecy(VICTIM = "A", CLASS = "kemBroken", MAX_STEP = 6, MSGS = 2, MUTANT = "none").* }
module secBclassical { import ratchet_secrecy(VICTIM = "B", CLASS = "classical", MAX_STEP = 6, MSGS = 2, MUTANT = "none").* }
module secBquantum   { import ratchet_secrecy(VICTIM = "B", CLASS = "quantum",   MAX_STEP = 6, MSGS = 2, MUTANT = "none").* }
module secBkem       { import ratchet_secrecy(VICTIM = "B", CLASS = "kemBroken", MAX_STEP = 6, MSGS = 2, MUTANT = "none").* }
