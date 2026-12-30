// -*- mode: Bluespec; -*-
//
// One node's admission of frames, across restarts and with a wrong clock:
// RFC 0001 sections 5.1 and 6.7, as coded in `sigylowire-core` (`NodeIngress`,
// `InMemoryReplayGuard`, `EpochWindow`). The traces are replayed against that
// code by `crates/sigylowire-core/tests/mbt_node_replay.rs`.
//
// Modelled: one action per call of the API (`accept`, `install_key`,
// `advance_to`), an epoch log whose write may fail, a crash between two calls
// or inside `accept`, and the restart, with the epoch log or without it.
//
// The network is the attacker: it may deliver any frame, for any epoch, at any
// time and as often as it likes. So the model keeps no list of frames in
// flight, and a replay is simply a second delivery.
//
// Duties of the caller, which the core cannot check (see "Declared limits"):
//  - give `resuming_after` what the epoch log holds, never an older copy;
//  - if the log is missing, generate new keys, and only then use `starting_at`;
//  - read the clock, install the key of each epoch, limit the rate of links.
//
// Left out: size, prefix, kind and destination of a frame, invalid routing
// (SW-045: for the state it is a header that does not open), the delay before
// forwarding, saturation at the end of time, the deletion of keys from disk.
//
// Cannot show: anything about cryptography (a header opens or it does not);
// that `register` is atomic among threads (D02: here `&mut self` ensures it);
// timing. Exploration is random or bounded, so it is not a proof.
module node_replay {
  /// Tags remembered per epoch.
  const CAPACITY: int
  /// Distinct genuine frames per epoch and key.
  const FRAMES: int
  /// "careful", or the duty that the caller neglects: "staleLog", "keepsKeys".
  const CALLER: str
  /// "none", or the bug injected by node_replay_mutants.qnt.
  const MUTANT: str

  // The names and values of `core/layout.rs`, in seconds. The Rust test reads
  // them from this text.
  pure val EPOCH = 3600
  pure val TOLERANCE = 900
  pure val LEAD = 600

  /// Longest round trip and clock error that SW-021 allows for.
  pure val ROUND_TRIP = 1200
  pure val CLOCK_ERROR = 120

  /// The first epoch of the model.
  pure val E0 = 1000
  /// No epoch: an empty log, or nothing recorded in this run.
  pure val NONE = -1

  /// A genuine frame. `gen` counts the times the node generated new keys.
  type Frame = { epoch: int, gen: int, n: int }
  type Window = { now: int, oldest: int }
  pure val NO_FRAME: Frame = { epoch: NONE, gen: 0, n: 0 }

  /// What the last action did: all that the Rust test needs to repeat it. `win0`,
  /// `log0` and `recorded0` are the state right before it. `tags0` too, but without
  /// the tags that its `advance_to` closed.
  type Last = {
    op: str, kind: str, frame: Frame, io: str, outcome: str,
    win0: Window, tags0: Set[Frame], log0: int, recorded0: int
  }

  // The world.
  var trueTime: int
  /// The node's clock minus the true time.
  var offset: int
  /// Which generation of keys the node uses.
  var gen: int

  // Durable.
  /// The epoch log: the highest epoch ever opened.
  var log: int
  /// Epochs whose key is on disk. In the worst case nobody ever deletes them.
  var stored: Set[int]

  // The node's memory.
  var up: bool
  var win: Window
  var held: Set[int]
  var tags: Set[Frame]
  var recorded: int

  // Ghosts.
  var accepted: Set[Frame]
  var acceptedTwice: Set[Frame]
  /// This run began with an open window and never read a clock that was wrong
  /// by more than CLOCK_ERROR.
  var steady: bool
  /// The last epoch that this run tried and failed to log.
  var failedAt: int
  /// The highest `oldest` of any run.
  var highest: int
  var last: Last

  // ------------------------------------------------------------------ epoch.rs

  pure def max(a: int, b: int): int = if (a > b) a else b
  pure def within(x: int, bound: int): bool = -bound <= x and x <= bound

  pure val tolerance = if (MUTANT == "wideTolerance") 1801 else TOLERANCE
  pure val lead = if (MUTANT == "noLead") 0 else LEAD

  pure def containing(t: int): int = t / EPOCH
  pure def forSending(t: int): int = containing(t + lead)
  pure def oldestAt(t: int): int = containing(t - tolerance)
  pure def newestAt(t: int): int = containing(t + tolerance)

  pure def startingAt(t: int): Window = { now: t, oldest: oldestAt(t) }

  pure def resumingAfter(lastOpened: int, t: int): Window = {
    now: t,
    oldest:
      if (MUTANT == "clockOnlyResume") newestAt(t) + 1
      else if (MUTANT == "resumesLate") max(lastOpened, newestAt(t)) + 2
      else if (MUTANT == "logOnlyResume") lastOpened + 1
      else if (MUTANT == "resumeOpen") oldestAt(t)
      else max(lastOpened, newestAt(t)) + 1
  }

  pure def advance(w: Window, t: int): Window =
    if (MUTANT == "followsClock") startingAt(t)
    else
      val latest = max(w.now, t)
      { now: latest, oldest: max(w.oldest, oldestAt(latest)) }

  pure def newest(w: Window): int = newestAt(w.now)
  pure def admits(w: Window, e: int): bool = w.oldest <= e and e <= newest(w)

  // --------------------------------------------------------------------- state

  /// What the node reads on its clock.
  val now = trueTime + offset

  /// `close_epochs`: keys and tags of the epochs before the window.
  def keysLeft(w: Window): Set[int] =
    if (MUTANT == "keepsOldKeys") held else held.filter(e => e >= w.oldest)
  def tagsLeft(w: Window): Set[Frame] =
    if (MUTANT == "keepsOldTags") tags else tags.filter(f => f.epoch >= w.oldest)

  /// Epochs worth naming: around the true time and around the node's clock.
  val nearby = Set(-1, 0, 1, 2).map(d => containing(trueTime) + d)
    .union(Set(-1, 0, 1).map(d => containing(now) + d))

  action init = all {
    trueTime' = E0 * EPOCH + 1800,
    offset' = 0,
    gen' = 0,
    log' = NONE,
    stored' = Set(E0),
    up' = true,
    win' = startingAt(E0 * EPOCH + 1800),
    held' = Set(E0),
    tags' = Set(),
    recorded' = NONE,
    failedAt' = NONE,
    accepted' = Set(),
    acceptedTwice' = Set(),
    steady' = true,
    highest' = E0,
    last' = {
      op: "init", kind: "", frame: NO_FRAME, io: "", outcome: "",
      win0: startingAt(E0 * EPOCH + 1800), tags0: Set(), log0: NONE, recorded0: NONE
    }
  }

  // ------------------------------------------------------------- building blocks

  action worldStays = all { trueTime' = trueTime, offset' = offset }
  action diskStays = all { gen' = gen, log' = log, stored' = stored }
  action noFrameAccepted = all { accepted' = accepted, acceptedTwice' = acceptedTwice }

  /// The node goes on with this window. Reading the clock can end `steady`.
  action runsOn(w: Window): bool = all {
    up' = up,
    win' = w,
    held' = keysLeft(w),
    steady' = (steady and within(offset, CLOCK_ERROR)),
    highest' = max(highest, w.oldest)
  }

  /// All that was in memory is lost.
  action dies(w: Window): bool = all {
    up' = false,
    win' = w,
    held' = Set(),
    tags' = Set(),
    recorded' = NONE,
    failedAt' = NONE,
    steady' = false,
    highest' = max(highest, w.oldest)
  }

  action did(op: str, outcome: str, kept: Set[Frame]): bool =
    didTo(op, "", NO_FRAME, "", outcome, kept)

  action didTo(
    op: str, kind: str, f: Frame, io: str, outcome: str, kept: Set[Frame]
  ): bool =
    last' = {
      op: op, kind: kind, frame: f, io: io, outcome: outcome,
      win0: win, tags0: kept, log0: log, recorded0: recorded
    }

  // ------------------------------------------------------------------- the world

  action passes(seconds: int): bool = all {
    trueTime' = trueTime + seconds,
    offset' = offset,
    diskStays, noFrameAccepted,
    up' = up, win' = win, held' = held, tags' = tags, recorded' = recorded, failedAt' = failedAt,
    steady' = steady, highest' = highest,
    did("tick", "", tags)
  }

  /// Drift within the tolerance, a jump, or a correction. Never seen by the
  /// node until its next call.
  action clockSet(error: int): bool = all {
    trueTime' = trueTime,
    offset' = error,
    diskStays, noFrameAccepted,
    up' = up, win' = win, held' = held, tags' = tags, recorded' = recorded, failedAt' = failedAt,
    steady' = steady, highest' = highest,
    did("setClock", "", tags)
  }

  // --------------------------------------------------------------- NodeIngress

  /// `advance_to`: a node without traffic closes its epochs too.
  action advanceTo = all {
    up,
    val w = advance(win, now)
    all {
      runsOn(w),
      tags' = tagsLeft(w),
      recorded' = recorded, failedAt' = failedAt,
      did("advanceTo", "", tagsLeft(w))
    },
    worldStays, diskStays, noFrameAccepted
  }

  /// `install_key`, for any epoch: late, on time or early.
  action installKey(e: int): bool = all {
    up,
    val w = advance(win, now)
    val left = keysLeft(w)
    val outcome =
      if (MUTANT == "installUnchecked") (if (e.in(left)) "alreadyInstalled" else "installed")
      else if (e < (if (MUTANT == "installThenAdvance") win.oldest else w.oldest)) "epochForgotten"
      else if (e.in(left)) "alreadyInstalled"
      else "installed"
    val fresh = if (outcome == "installed") Set(e) else Set()
    all {
      up' = up,
      win' = w,
      held' = left.union(fresh),
      tags' = tagsLeft(w),
      recorded' = recorded, failedAt' = failedAt,
      steady' = (steady and within(offset, CLOCK_ERROR)),
      highest' = max(highest, w.oldest),
      stored' = stored.union(fresh),
      didTo("installKey", "", { epoch: e, gen: gen, n: 0 }, "", outcome, tagsLeft(w))
    },
    gen' = gen, log' = log,
    worldStays, noFrameAccepted
  }

  /// `accept`. `kind` is what reached the node:
  ///  - "genuine": the frame itself, for the first time or again;
  ///  - "tampered": a copy whose payload was changed, noticed by the last hop;
  ///  - "forged": a header that does not open.
  /// `io` is what happens on the way, if the call gets that far:
  ///  - "ok"; "logFails"; "logFailsWritten": an error, but the write took place;
  ///  - "crashAfterLog", "crashAfterTag": the node dies right after that step.
  action accept(kind: str, f: Frame, io: str): bool = all {
    up,
    val w = advance(win, now)
    val kept = tagsLeft(w)
    val opens = kind != "forged" and f.gen == gen and f.epoch.in(keysLeft(w))
    val inWindow = admits(w, f.epoch)
    // `record_open_epochs`
    val target = if (MUTANT == "logsFrameEpoch") f.epoch else newest(w)
    val early = MUTANT == "logBeforeAuth"
    val writes = inWindow and (opens or early) and recorded < target
    val lands = writes and io != "logFails"
    val fails = writes and io.in(Set("logFails", "logFailsWritten"))
    val refused = fails and MUTANT != "ignoresLogError"
    // `register`
    val mine = kept.filter(t => t.epoch == f.epoch)
    val counted = if (MUTANT == "globalCapacity") kept else mine
    val room = counted.size() < (if (MUTANT == "oneTooMany") CAPACITY + 1 else CAPACITY)
    val evicts = MUTANT == "evictsWhenFull" and not(room)
    val isNew = not(f.in(kept))
    val reaches =
      inWindow and (opens or MUTANT == "tagBeforeAuth")
      and (not(refused) or MUTANT == "logAfterTag")
      and not(writes and io == "crashAfterLog")
    val registers = reaches and isNew and (room or evicts)
    val outcome =
      if (not(inWindow)) "outsideWindow"
      else if (not(opens)) "authentication"
      else if (refused) "epochLog"
      else if (writes and io == "crashAfterLog") "crashed"
      else if (not(isNew)) "replayed"
      else if (not(room) and not(evicts)) "full"
      else if (io == "crashAfterTag") "crashed"
      else if (kind == "tampered") "authentication"
      else "accepted"
    all {
      if (outcome == "crashed") dies(w)
      else all {
        runsOn(w),
        tags' =
          if (not(registers)) kept
          else if (evicts) kept.exclude(mine).union(Set(f))
          else kept.union(Set(f)),
        recorded' =
          if (writes and (not(fails) or MUTANT == "marksBeforeWriting")) target else recorded,
        failedAt' = if (writes and not(lands)) target else failedAt
      },
      log' = if (lands) target else log,
      accepted' = if (outcome == "accepted") accepted.union(Set(f)) else accepted,
      acceptedTwice' =
        if (outcome == "accepted" and f.in(accepted)) acceptedTwice.union(Set(f))
        else acceptedTwice,
      didTo("accept", kind, f, io, outcome, kept)
    },
    gen' = gen, stored' = stored,
    worldStays
  }

  // ---------------------------------------------------------- crash and restart

  /// Between two calls. Inside `accept` see `io`.
  action crash = all {
    up,
    dies(win),
    did("crash", "", Set()),
    worldStays, diskStays, noFrameAccepted
  }

  /// A new process. The caller reads the log and picks the constructor of
  /// `EpochWindow`; `NodeIngress::new` closes the epochs before the window.
  action restart(logLost: bool): bool = all {
    not(up),
    val seen =
      if (logLost) NONE
      else if (CALLER == "staleLog" and log != NONE) log - 1
      else log
    val fresh = seen == NONE
    val w = if (fresh) startingAt(now) else resumingAfter(seen, now)
    val renews = fresh and CALLER != "keepsKeys"
    val onDisk =
      if (renews) Set(0, 1, 2).map(d => containing(now) + d) else stored
    all {
      up' = true,
      win' = w,
      held' = onDisk.filter(e => MUTANT == "keepsOldKeys" or e >= w.oldest),
      tags' = Set(),
      recorded' = NONE,
      failedAt' = NONE,
      log' = seen,
      stored' = onDisk,
      gen' = if (renews) gen + 1 else gen,
      steady' = (fresh and within(offset, CLOCK_ERROR)),
      highest' = if (renews) w.oldest else max(highest, w.oldest),
      did("restart", if (fresh) "startingAt" else "resumingAfter", Set())
    },
    worldStays, noFrameAccepted
  }

  // ---------------------------------------------------------------------- steps

  action deliver(kinds: Set[str], ios: Set[str]): bool = {
    nondet kind = kinds.oneOf()
    nondet epoch = nearby.oneOf()
    nondet madeFor = Set(0, gen).oneOf()
    nondet n = 0.to(FRAMES - 1).oneOf()
    nondet io = ios.oneOf()
    accept(kind, { epoch: epoch, gen: madeFor, n: n }, io)
  }

  action tick = {
    nondet seconds = Set(1, 60, 900, 1200, 1800, 3600).oneOf()
    passes(seconds)
  }
  action setClock = {
    nondet error = Set(-10800, -3600, -120, -20, 0, 120, 3600, 10800).oneOf()
    clockSet(error)
  }
  action install = {
    nondet epoch = nearby.oneOf()
    installKey(epoch)
  }
  action comeBack = {
    nondet logLost = Set(true, false).oneOf()
    restart(logLost)
  }

  pure val KINDS = Set("genuine", "tampered", "forged")
  pure val IOS = Set("ok", "logFails", "logFailsWritten", "crashAfterLog", "crashAfterTag")

  /// Everything, everywhere.
  action step = any {
    tick, setClock, advanceTo, install, deliver(KINDS, IOS), crash, comeBack
  }

  // Restrictions of `step`, so that random walks reach the long scenarios.

  /// A good clock and no failure: traffic, keys and time.
  action stepCalm = any {
    nondet seconds = Set(60, 900, 1200).oneOf()
    passes(seconds),
    advanceTo, install,
    deliver(KINDS, Set("ok")),
    deliver(Set("genuine"), Set("ok"))
  }

  /// Restarts that keep the log, around a clock that is wrong or gets fixed.
  action stepRestart = any {
    tick, setClock, install, crash, restart(false),
    deliver(Set("genuine"), IOS),
    deliver(Set("genuine"), Set("ok"))
  }

  /// Restarts that find no log, and traffic for the epoch of the clock.
  action stepLostLog = any {
    passes(60), crash, restart(true),
    {
      nondet madeFor = 0.to(gen).oneOf()
      nondet n = 0.to(FRAMES - 1).oneOf()
      accept("genuine", { epoch: containing(now), gen: madeFor, n: n }, "ok")
    }
  }

  // ----------------------------------------------------------------- properties

  /// SW-041, SW-042, D03, D14: a genuine frame is accepted at most once, ever:
  /// across restarts, lost logs and clocks set back.
  val atMostOnce = acceptedTwice == Set()

  /// SW-022, first half: whoever holds the key of an epoch also remembers every
  /// frame accepted under it. A key without its tags reopens the replay.
  val noKeyWithoutTags =
    accepted.forall(f => (f.gen == gen and f.epoch.in(held)) implies f.in(tags))

  /// SW-022, second half: no tags left behind for an epoch without its key.
  val noTagsWithoutKey = tags.forall(f => f.epoch.in(held))

  /// SW-022, SW-042: no key of a closed or excluded epoch is held, whether it
  /// was kept, loaded at the restart or installed late.
  val noKeyOfAClosedEpoch = up implies held.forall(e => e >= win.oldest)

  /// SW-020: never more than two epochs at once.
  val atMostTwoEpochs = newest(win) - win.oldest <= 1

  /// SW-034, SW-040, SW-045, D01: a header that does not open changes neither
  /// the tags nor the log, nor kills the node.
  val forgedChangesNothing =
    (last.op == "accept" and last.kind == "forged") implies
      (up and tags == last.tags0 and log == last.log0)

  /// SW-040, SW-042: a refusal burns no tag, so the frame can still be accepted
  /// later. The one exception is a tampered copy: see `noCopyBurnsATag`.
  val refusalBurnsNothing =
    (last.op == "accept" and up and last.outcome != "accepted" and last.kind != "tampered")
      implies tags == last.tags0

  /// SW-041, A02: no tag of an open epoch is ever dropped to make room.
  val nothingEvicted = (last.op == "accept" and up) implies last.tags0.subseteq(tags)

  /// SW-041: the capacity of an epoch is a hard limit.
  val capacityHolds =
    tags.forall(f => tags.filter(t => t.epoch == f.epoch).size() <= CAPACITY)

  /// SW-041: the capacity is per epoch, so a frame is refused for lack of room only
  /// if its own epoch is full.
  val fullOnlyWhenFull = last.outcome == "full" implies
    last.tags0.filter(t => t.epoch == last.frame.epoch).size() >= CAPACITY

  /// SW-020 (glossary: "the accepted window never moves back"), in one run.
  val windowNeverMovesBack =
    (up and last.op != "restart") implies
      (win.now >= last.win0.now and win.oldest >= last.win0.oldest)

  /// SW-042: when a frame is accepted, the highest open epoch is on disk.
  val loggedBeforeAcceptance = and {
    accepted.forall(f => f.gen == gen implies log >= f.epoch),
    last.outcome == "accepted" implies log >= newest(win)
  }

  /// SW-042: after a restart only epochs later than the log and than all those
  /// open by the clock, and from the first of them: no later than needed.
  val resumesAfterTheClock = last.outcome == "resumingAfter" implies and {
    win.oldest > log,
    win.oldest > newestAt(now),
    win.oldest <= max(log, newestAt(now)) + 1
  }

  /// SW-021: while the clock is good, the epoch chosen by any client is open for
  /// the whole round trip. Judged as the node would, were it called now.
  def fits(w: Window): bool =
    Set(0, ROUND_TRIP).forall(trip => Set(-CLOCK_ERROR, CLOCK_ERROR).forall(error =>
      admits(w, forSending(trueTime - trip + error))))
  val roundTripFits =
    (up and steady and within(offset, CLOCK_ERROR)) implies fits(advance(win, now))

  /// All of the above, for Apalache.
  val safety = and {
    atMostOnce, noKeyWithoutTags, noTagsWithoutKey, noKeyOfAClosedEpoch, atMostTwoEpochs,
    forgedChangesNothing, refusalBurnsNothing, nothingEvicted, capacityHolds, fullOnlyWhenFull,
    windowNeverMovesBack, loggedBeforeAcceptance, resumesAfterTheClock, roundTripFits
  }

  // ------------------------------------------------------------ Declared limits
  // Each of these is FALSE, and the plan requires it to fail. `atMostOnce` also
  // fails if the caller neglects a duty: instances `_stale_log`, `_kept_keys`.

  /// AUDIT.md: whoever changes the payload on the way burns the tag.
  val noCopyBurnsATag =
    (last.op == "accept" and up and last.outcome != "accepted") implies tags == last.tags0

  /// SW-020 read literally, "according to the local clock": once the clock is
  /// set back, the window stays ahead of it.
  val openByTheClockOfNow =
    last.outcome == "accepted" implies admits(startingAt(now), last.frame.epoch)

  /// The window can move back across a restart: only an accepted frame writes
  /// the log, so epochs that a clock jump opened leave no trace. No replay
  /// follows, because nothing was accepted in them.
  val windowNeverMovesBackAcrossRestarts = up implies win.oldest >= highest

  /// AUDIT.md: after a jump ahead the node refuses good frames even once the
  /// clock is right again; after a restart, until the next epoch.
  val goodClockSuffices = (up and within(offset, CLOCK_ERROR)) implies fits(advance(win, now))

  // ------------------------------------------------------------------ witnesses
  // Negated scenarios: the plan requires each to be violated.

  val W_replayRefused = last.outcome != "replayed"
  val W_full = last.outcome != "full"
  /// Two epochs together hold more tags than one of them may.
  val W_roomPerEpoch = not(last.outcome == "accepted" and tags.size() > CAPACITY)
  val W_forgedInWindow = not(last.kind == "forged" and last.outcome == "authentication")
  val W_tamperedBurns = not(last.kind == "tampered" and last.outcome == "authentication"
    and tags != last.tags0)
  val W_twoEpochs = not(up and win.oldest < newest(win)
    and tags.exists(f => f.epoch == win.oldest) and tags.exists(f => f.epoch == newest(win)))
  val W_epochClosed = not(last.op == "advanceTo" and tags == Set() and
    accepted.exists(f => f.gen == gen and f.epoch < win.oldest and f.epoch >= last.win0.oldest))
  val W_lateKeyRefused = not(last.op == "installKey" and last.outcome == "epochForgotten"
    and last.frame.epoch >= last.win0.oldest)
  val W_secondKeyRefused = last.outcome != "alreadyInstalled"
  val W_clockSetBack = not(last.outcome == "accepted" and now + EPOCH <= win.now)
  /// The log fails, and later, with the same epoch still to be logged, it works.
  val W_acceptsAfterLogError = not(last.outcome == "accepted"
    and failedAt == newest(win) and last.log0 < newest(win))
  /// The log is broken, but this epoch is already in it.
  val W_brokenLogUnneeded = not(last.outcome == "accepted" and last.io == "logFails")
  val W_crashAfterLog = not(last.outcome == "crashed" and log != last.log0)
  val W_crashAfterTag = not(last.outcome == "crashed" and log == last.log0)
  /// A frame accepted before the restart comes back while, by the clock, its
  /// epoch is open.
  val W_replayAfterRestart = not(last.outcome == "outsideWindow"
    and accepted.exists(f => f.gen == gen and f.epoch == last.frame.epoch)
    and last.frame.epoch < win.oldest and admits(startingAt(now), last.frame.epoch))
  /// The same, but the clock of the restart was so slow that the epoch had yet to
  /// open (D14). Now the clock is right.
  val W_slowReplay = not(last.outcome == "outsideWindow"
    and accepted.exists(f => f.gen == gen and f.epoch == last.frame.epoch)
    and last.frame.epoch == log and win.oldest == log + 1
    and log > newest(last.win0) and admits(startingAt(now), log))
  /// The clock of the restart has gone past the epoch in the log.
  val W_clockPastTheLog = not(last.outcome == "resumingAfter" and log < newestAt(now))
  /// A frame before the restart and one after it, with the same keys.
  val W_acceptsAfterRestart = not(last.outcome == "accepted" and gen == 0 and not(steady)
    and accepted.exists(f => f.epoch <= last.log0) and last.recorded0 == NONE
    and last.log0 != NONE)
  /// The log is lost, and the same epoch goes on with new keys.
  val W_newKeys = not(last.outcome == "accepted" and gen > 0
    and accepted.exists(f => f.gen < gen and f.epoch == last.frame.epoch))
}

/// The real code: one frame of room to spare is enough to fill an epoch.
module node_replay_main {
  import node_replay(CAPACITY = 2, FRAMES = 3, CALLER = "careful", MUTANT = "none").*
}

/// Smaller, for Apalache.
module node_replay_small {
  import node_replay(CAPACITY = 1, FRAMES = 2, CALLER = "careful", MUTANT = "none").*
}

/// The caller restores an old copy of the epoch log.
module node_replay_stale_log {
  import node_replay(CAPACITY = 2, FRAMES = 1, CALLER = "staleLog", MUTANT = "none").*
}

/// The log is missing and the caller goes on with the old keys.
module node_replay_kept_keys {
  import node_replay(CAPACITY = 2, FRAMES = 1, CALLER = "keepsKeys", MUTANT = "none").*
}
