// -*- mode: Bluespec; -*-
//
// Replies through single-use reply blocks (SURB), as RFC 0001 describes them:
// sections 5.1, 5.2, 6.5, 6.7, 8, 10 and 14 (SW-015, SW-023, SW-038, SW-047,
// SW-048, SW-061, SW-065, SW-088). `limit` lines of the plan are what the text
// does not promise.
//
// One client works on one slot of a flow it writes and reads itself (SW-082):
// DEPOSIT, FETCH, then ACK_DELETE 1 to 24 hours after the read or after the last
// day of the DEPOSIT, whichever is later. Closing a contact means
// here abandoning that flow, which SW-088 treats alike. Three nodes hold a key
// and a replay set: the mailbox edge "M", one mix "X" on the way back, the
// gateway "G". The network, and in `deliver` a hostile gateway, copies, delays,
// drops, reorders, alters and relabels.
//
// Left out: the client's second gateway (so a session is one connection, and
// a retry returns where the first try did), EPOCH_SYNC, the mixes on the way in
// and two of the three on the way back (the same rule as X), clock skew and
// exact margins (surb_timing), the second replica, other writers and clocks at
// midnight (slot_lifecycle), the capacity and storage of the replay set
// (node_replay), cover traffic.
//
// Cryptography is an oracle: a header opens only at its node and epoch, a
// payload only with the keys of its own SURB. The model says nothing about
// cryptography or statistical anonymity. It rests on simulation: bounded random
// walks, no proof.
module surb_replies {
  // --- Parameters ------------------------------------------------------
  /// Reads stop after this many SURBs, to bound a run.
  const MAX_SURBS: int
  /// Faults allowed to the `fair` step, for P11.
  const FAULTS: int
  /// Ages in days of the slot at the start. 0: its blob is not sent yet; 1: the
  /// same, on the last day the mailbox takes it; 13: written, near its expiry.
  const AGES: Set[int]
  /// "none", or an injected bug: see surb_replies_mutants.qnt.
  const MUTANT: str

  pure val EPOCH_SECONDS = 3600
  pure val EPOCH_TOLERANCE_SECONDS = 900
  pure val SENDER_LEAD_SECONDS = 600
  pure val DAY_SECONDS = 86400
  /// SW-038: life of the reply keys after the end of the epoch window.
  pure val REPLY_KEYS = 10800
  /// SW-048: longest wait of a response at the mailbox.
  pure val HOLD_MAX = 120
  /// SW-081 allows 200 frames; here only "full" and "not full" matter.
  pure val QUEUE_MAX = 1
  /// SW-088: 40 to 120 minutes after the send.
  pure val RETRY_GAPS = Set(2400, 4000, 7200)
  /// SW-083: the rotation comes back to a counter after 25 to 40 minutes.
  pure val ROTATION = 2400
  /// SW-061: 1 to 24 hours, from the read or from the start of `slot_day + 2`.
  pure val ACK_DELAYS = Set(3600, 30000, 86400)
  /// SW-023: a blob expires at the start of day `slot_day + 15`.
  pure val BLOB_DAYS = 15
  /// 23:18 of day 20: a retry after 40 minutes leaves at 23:58.
  pure val T0 = 21 * DAY_SECONDS - 2520
  pure val OPS = Set("DEPOSIT", "FETCH", "ACK_DELETE")
  pure val NODES = Set("M", "X", "G")

  // --- State -----------------------------------------------------------
  /// A request frame, its SURB inside. `surb` also stands for the replay tags
  /// of the headers: a new SURB travels in a new frame (SW-033). `goodHop`: the
  /// first hop is an L1 mix of that epoch (SW-047).
  type Request = { surb: int, op: str, epoch: int, surbEpoch: int, goodHop: bool,
                   session: int, blob: int }
  /// A response frame. `answer`: OK, MISS, REFUSED or "0x80" (SW-037). `blob`: 0
  /// for none. `intact`: nobody altered the payload.
  type Reply = { surb: int, epoch: int, session: int, answer: str, blob: int, intact: bool }
  /// `newest` is on disk, the rest in memory. `barred`: epochs up to this one
  /// are refused since the last restart. `opens` is ghost: openings per tag.
  type Node = { keys: Set[int], seen: int -> Set[int], window: int, barred: int,
                newest: int, offset: int, opens: int -> int }
  /// A DEPOSIT or an ACK_DELETE on the client's disk: none, due (never sent),
  /// sent, OK, REFUSED or wiped, and the instant from which it may be sent.
  type Job = { state: str, at: int }
  type Entry = { epoch: int, op: str }
  type State = {
    now: int, nodes: str -> Node,
    // In flight: to the mailbox, to the mix, to the gateway.
    requests: Set[Request], toMix: Set[Reply], toGate: Set[Reply],
    // Mailbox. Slot: free, written, pending (deletion), deleted, expired.
    slotDay: int, slot: str, blob: int, midnight: int, tokens: int,
    held: Set[{ reply: Reply, release: int }],
    // Gateway.
    session: int, queue: List[Reply],
    // Client. `pending` lives in memory only.
    pending: int -> Entry, next: int, jobs: str -> Job, lastFetch: int, got: bool,
    closed: bool,
    // Ghosts: only the properties, the witnesses and the header oracle read them.
    issued: int -> Entry, used: Set[int], accepted: int -> int, answers: str -> int,
    runs: int -> int, writes: int, writtenAt: int, said: Set[(str, str)], refusals: Set[int],
    okSeen: Set[str], owed: Set[str], opened: Set[int], blobReads: int, ackFrom: int,
    accepts: int, emitted: int, swallowed: int,
    faults: int, event: str,
  }
  var s: State

  // --- Time (section 5.1) ----------------------------------------------
  pure def max2(a: int, b: int): int = if (a > b) a else b
  pure def windowEnd(e: int): int = (e + 1) * EPOCH_SECONDS + EPOCH_TOLERANCE_SECONDS
  pure def isOpen(e: int, t: int): bool =
    and { e * EPOCH_SECONDS - EPOCH_TOLERANCE_SECONDS <= t, t < windowEnd(e) }
  pure def openAt(t: int): Set[int] =
    Set(-1, 0, 1).map(d => t / EPOCH_SECONDS + d).filter(e => isOpen(e, t))
  pure def sendEpoch(t: int): int = (t + SENDER_LEAD_SECONDS) / EPOCH_SECONDS
  /// SW-023, on true time.
  pure def dayAccepted(day: int, t: int): bool = or {
    day == t / DAY_SECONDS, day == t / DAY_SECONDS - 1,
    day == t / DAY_SECONDS + 1 and t % DAY_SECONDS >= DAY_SECONDS - 240,
  }
  pure def newestOpenAt(t: int): int = openAt(t).fold(0, (a, e) => max2(a, e))

  // --- Node (section 6.7) ----------------------------------------------
  pure def bump(m: int -> int, k: int): int -> int =
    if (m.keys().contains(k)) m.set(k, m.get(k) + 1) else m.put(k, 1)

  /// Moves the window forward: closed epochs lose key and set together, new
  /// ones get both (SW-022).
  pure def refresh(n: Node, now: int): Node = {
    val w = if (MUTANT == "windowFollowsClock") now + n.offset else max2(n.window, now + n.offset)
    val open = openAt(w).filter(e => e > n.barred)
    val live = if (MUTANT == "keepsOldEpochs") open.union(n.keys) else open
    val sets = if (MUTANT == "setGoesFirst") live.filter(e => w < (e + 1) * EPOCH_SECONDS) else live
    { ...n, window: w, keys: live,
      seen: sets.mapBy(e => if (n.seen.keys().contains(e)) n.seen.get(e) else Set()) }
  }

  /// Memory is lost and the clock may come back behind (SW-042, trap D14).
  pure def restarted(n: Node, now: int, back: int): Node = {
    val t = now + n.offset - back
    val barred =
      if (MUTANT == "restartKeepsEpoch") n.barred
      else if (MUTANT == "restartTrustsClock") max2(n.barred, newestOpenAt(t))
      else max2(n.newest, newestOpenAt(t))
    refresh({ ...n, seen: Map(), window: t, offset: n.offset - back, barred: barred }, now)
  }

  pure def accepts(n: Node, epoch: int, tag: int): bool = and {
    n.keys.contains(epoch),
    not(n.seen.keys().contains(epoch)) or not(n.seen.get(epoch).contains(tag)),
  }
  /// The number saved is that of the highest epoch open when a frame is accepted
  /// (SW-042).
  pure def register(n: Node, epoch: int, tag: int): Node = { ...n,
    seen: if (n.seen.keys().contains(epoch)) n.seen.setBy(epoch, old => old.union(Set(tag))) else n.seen,
    newest: n.keys.fold(n.newest, (a, e) => max2(a, e)), opens: bump(n.opens, tag) }

  // --- Whole-state steps, one per atomic step of an actor --------------
  /// A discarded frame, anywhere (SW-043): nothing leaves because of it.
  pure def discarded(st: State, why: str): State =
    { ...st, emitted: st.emitted + (if (MUTANT == "errorFrame") 1 else 0), event: why }

  pure def openJob(j: Job): bool = j.state == "due" or j.state == "sent"
  /// When a job no longer serves (SW-088).
  pure def endOf(st: State, op: str): int =
    (st.slotDay + (if (op == "DEPOSIT") 2 else BLOB_DAYS)) * DAY_SECONDS

  /// Time passes: windows, reply keys, jobs, midnight (SW-062), expiry (SW-023).
  pure def waited(st: State, dt: int): State = {
    val t = st.now + dt
    val today = t / DAY_SECONDS
    { ...st, now: t, event: "wait",
      nodes: st.nodes.keys().mapBy(i => refresh(st.nodes.get(i), t)),
      pending: st.pending.keys()
        .filter(i => t < windowEnd(st.pending.get(i).epoch) + REPLY_KEYS)
        .mapBy(i => st.pending.get(i)),
      jobs: st.jobs.keys().mapBy(op => {
        val j = st.jobs.get(op)
        if (openJob(j) and t >= endOf(st, op)) { ...j, state: "wiped" } else j
      }),
      owed: st.owed.filter(op => t < endOf(st, op)),
      slot: if (today >= st.slotDay + BLOB_DAYS) "expired"
            else if (st.slot == "pending" and today >= st.midnight) "deleted" else st.slot }
  }

  /// The client may use an instant of its schedule for `op`. Closing the contact
  /// stops the reads and a DEPOSIT never sent, nothing else. A FETCH has no
  /// timer: the rotation comes back to it, now and then within minutes, because
  /// each round has its own random order.
  pure def mayStart(st: State, op: str): bool =
    if (op == "FETCH") and {
      not(st.got), not(st.closed), st.now > st.lastFetch, st.next <= MAX_SURBS,
      not(MUTANT == "readsOnce" and st.lastFetch > 0),
    } else {
      val j = st.jobs.get(op)
      and {
        openJob(j), st.now >= j.at,
        not(op == "DEPOSIT" and j.state == "due" and st.closed),
        not(MUTANT == "neverRetries" and j.state == "sent"),
      }
    }

  /// A request leaves, first or repeated: a new frame, a new SURB, the same blob
  /// (SW-033, SW-052). A mutant sends again the very frame it sent before.
  pure def requested(st: State, op: str, gap: int): State = {
    val old = st.issued.keys().filter(i => st.issued.get(i).op == op)
    val again = MUTANT == "sameFrameAgain" and old != Set()
    val id = if (again) old.fold(0, (a, i) => max2(a, i)) else st.next
    val entry = if (again) st.issued.get(id) else { epoch: sendEpoch(st.now), op: op }
    { ...st, next: if (again) st.next else st.next + 1,
      requests: st.requests.union(Set({ surb: id, op: op, epoch: entry.epoch,
        surbEpoch: entry.epoch, goodHop: true, session: st.session,
        blob: if (op != "DEPOSIT") 0 else if (MUTANT == "encryptsAgain") id else 1 })),
      pending: st.pending.put(id, entry), issued: st.issued.put(id, entry),
      jobs: if (op == "FETCH") st.jobs else st.jobs.set(op, { state: "sent", at: st.now + gap }),
      lastFetch: if (op == "FETCH") st.now else st.lastFetch,
      owed: if (op == "DEPOSIT") st.owed.union(Set(op)) else st.owed,
      event: if (op == "FETCH") "FETCH" else if (old != Set()) "retry" else "request" }
  }

  pure def inUse(st: State): bool = st.slot.in(Set("written", "pending", "deleted"))
  /// Outcome and effect of a command: the share of section 8 that replies need.
  /// `full`: the mailbox has no room. A slot in use decides alone (SW-065).
  pure def command(st: State, r: Request, full: bool): { answer: str, slot: str, tokens: int } = {
    val refused = { answer: "REFUSED", slot: st.slot, tokens: st.tokens }
    if (r.op == "DEPOSIT") {
      val inDays = dayAccepted(st.slotDay, st.now)
      if (or { MUTANT == "tokenBeforeSlot" and st.tokens > 0, MUTANT == "dayBeforeSlot" and not(inDays) }) refused
      else if (not(inUse(st))) {
        if (not(inDays) or full) refused
        else { answer: "OK", slot: "written", tokens: st.tokens + 1 }
      } else if (st.slot != "deleted" and st.blob != r.blob) refused
      else { answer: "OK", slot: st.slot, tokens: st.tokens + (if (MUTANT == "retryPaysAgain") 1 else 0) }
    } else if (r.op == "FETCH")
      { answer: if (st.slot == "written" or st.slot == "pending") "OK" else "MISS",
        slot: st.slot, tokens: st.tokens }
    else { answer: "OK", slot: if (st.slot == "written") "pending" else st.slot, tokens: st.tokens }
  }

  /// The mailbox opens a request: tag, SURB (SW-047), command, wait (SW-048).
  pure def served(st: State, r: Request, hold: int, full: bool): State = {
    val m = st.nodes.get("M")
    if (not(accepts(m, r.epoch, r.surb))) discarded(st, "request discarded")
    else {
      val dead = or {
        r.epoch != r.surbEpoch,
        not(r.goodHop) and MUTANT != "hopUnchecked",
      }
      val exec = not(dead) or MUTANT == "runsBeforeChecking"
      val c = command(st, r, full)
      val wrote = exec and st.slot == "free" and c.slot == "written"
      val done = { ...st, nodes: st.nodes.set("M", register(m, r.epoch, r.surb)), accepts: st.accepts + 1,
        slot: if (exec) c.slot else st.slot, tokens: if (exec) c.tokens else st.tokens,
        blob: if (wrote) r.blob else st.blob,
        midnight: if (exec and c.slot == "pending" and st.slot == "written")
          st.now / DAY_SECONDS + 1 else st.midnight,
        runs: if (exec) bump(st.runs, r.surb) else st.runs,
        said: if (exec) st.said.union(Set((r.op, c.answer))) else st.said,
        refusals: if (exec and c.answer == "REFUSED" and inUse(st)) st.refusals.union(Set(st.now))
                  else st.refusals,
        writes: st.writes + (if (wrote) 1 else 0), writtenAt: if (wrote) st.now else st.writtenAt }
      if (dead) discarded({ ...done, swallowed: st.swallowed + 1 }, "dead SURB")
      else { ...done, event: "served", held: st.held.union(Set({ release: st.now + hold,
        reply: { surb: r.surb, epoch: r.surbEpoch, session: r.session, answer: c.answer,
                 blob: if (r.op == "FETCH" and c.answer == "OK") st.blob else 0, intact: true } })) }
    }
  }

  /// The response leaves with the epoch of its SURB (section 6.5).
  pure def released(st: State, h: { reply: Reply, release: int }): State = {
    val r = if (MUTANT == "replyTakesCurrentEpoch") { ...h.reply, epoch: st.now / EPOCH_SECONDS } else h.reply
    { ...st, held: st.held.exclude(Set(h)), toMix: st.toMix.union(Set(r)),
      emitted: st.emitted + 1, event: "released" }
  }

  /// `mac` covers the epoch: under another one the header does not open.
  pure def headerOpens(st: State, r: Reply): bool = st.issued.get(r.surb).epoch == r.epoch

  /// A mix opens a reply and passes it on; its delay is part of the transit.
  pure def mixed(st: State, r: Reply): State = {
    val x = st.nodes.get("X")
    if (not(headerOpens(st, r) and accepts(x, r.epoch, r.surb))) discarded(st, "reply discarded at mix")
    else { ...st, nodes: st.nodes.set("X", register(x, r.epoch, r.surb)),
           toGate: st.toGate.union(Set(r)), accepts: st.accepts + 1, emitted: st.emitted + 1,
           event: "mixed" }
  }

  /// The gateway opens layer 4. It cannot check the payload (section 6.3).
  pure def queued(st: State, r: Reply): State = {
    val g = st.nodes.get("G")
    if (not(headerOpens(st, r) and accepts(g, r.epoch, r.surb))) discarded(st, "reply discarded at gateway")
    else {
      val opened = { ...st, nodes: st.nodes.set("G", register(g, r.epoch, r.surb)), accepts: st.accepts + 1 }
      if (r.session != st.session) discarded({ ...opened, swallowed: st.swallowed + 1 }, "closed session")
      else if (st.queue.length() >= QUEUE_MAX) discarded({ ...opened, swallowed: st.swallowed + 1 }, "queue full")
      else { ...opened, queue: st.queue.append(r), event: "queued" }
    }
  }

  /// The client uses a response it could open.
  pure def answered(st: State, op: str, answer: str, blob: int, ackDelay: int): State =
    if (op == "FETCH") {
      // Once the blob is opened, the other responses change nothing (SW-088).
      val found = answer == "OK"
      val first = found and st.opened == Set()
      val counts = st.opened == Set() or MUTANT == "lateAnswersCount"
      val schedule = first or (MUTANT == "ackAfterMiss" and st.jobs.get("ACK_DELETE").state == "none")
      val from = max2(st.now, (st.slotDay + 2) * DAY_SECONDS) + ackDelay
      { ...st, got: if (counts) found else st.got,
        opened: if (first) Set(blob) else st.opened,
        blobReads: st.blobReads + (if (found and counts) 1 else 0),
        // Saved together with the opened blob (SW-061).
        jobs: if (schedule) st.jobs.set("ACK_DELETE", { state: "due", at: from }) else st.jobs,
        owed: if (schedule) st.owed.union(Set("ACK_DELETE")) else st.owed,
        ackFrom: if (schedule) from else st.ackFrom,
        event: if (st.opened == Set()) "read" else if (found) "second copy" else "late MISS" }
    } else {
      // An OK is final, before or after a REFUSED, which ends the repeats (SW-088).
      val keep = st.jobs.get(op).state == "OK" and answer != "OK" and MUTANT != "refusedUndoesOk"
      { ...st, jobs: if (keep) st.jobs else st.jobs.setBy(op, j => { ...j, state: answer }),
        owed: st.owed.exclude(Set(op)),
        okSeen: if (answer == "OK") st.okSeen.union(Set(op)) else st.okSeen,
        event: if (st.okSeen.contains(op) and answer == "REFUSED") "late REFUSED" else answer }
    }

  /// The client handles a DELIVER: the keys go first, then the payload is
  /// opened (SW-038). `label` is the surb_id the gateway wrote on it.
  pure def handled(st: State, r: Reply, label: int, ackDelay: int): State =
    if (not(st.pending.keys().contains(label))) { ...st, event: "unknown SURB" }
    else {
      val opens = r.intact and r.surb == label
      val op = st.pending.get(label).op
      val keep = MUTANT == "keysKept" or (MUTANT == "keysGoIfOpened" and not(opens))
      val burnt = { ...st, used: st.used.union(Set(label)),
        pending: if (keep) st.pending
                 else st.pending.keys().exclude(Set(label)).mapBy(i => st.pending.get(i)) }
      val got = { ...burnt, accepted: bump(st.accepted, label), answers: st.answers.setBy(op, n => n + 1) }
      if (opens and r.answer != "0x80") answered(got, op, r.answer, r.blob, ackDelay)
      // Unchecked, bytes that did not open can read as anything: say OK.
      else if (not(opens) and MUTANT == "zerosUnchecked") answered(got, op, "OK", 0, ackDelay)
      else if (opens and MUTANT == "malformedIsRefused") answered(got, op, "REFUSED", 0, ackDelay)
      // As a lost response (SW-037, section 14).
      else { ...burnt, event: if (opens) "malformed" else "unreadable" }
    }

  /// The head of the queue leaves. A hostile gateway may keep it (`again`) or
  /// change its surb_id.
  pure def delivered(st: State, label: int, again: bool, ackDelay: int): State = {
    val after = handled(st, st.queue.head(), label, ackDelay)
    if (again) after
    else { ...after, queue: st.queue.tail(), emitted: st.emitted + 1 }
  }

  /// A new connection: new session_id (SW-015), the old queue is gone.
  pure def reconnected(st: State): State =
    { ...st, session: st.session + 1, queue: [], swallowed: st.swallowed + st.queue.length(),
      event: "reconnected" }

  /// The contact is closed: its keys go, the scheduled ACK_DELETE and the sent
  /// DEPOSIT stay with their SURB keys (SW-088).
  pure def closing(st: State): State = { ...st, closed: true, event: "closed",
    pending: st.pending.keys().filter(i => st.pending.get(i).op != "FETCH").mapBy(i => st.pending.get(i)),
    jobs: if (MUTANT != "closingDropsJobs") st.jobs
          else st.jobs.keys().mapBy(_ => { state: "none", at: 0 }) }

  /// The client restarts: jobs and results are on disk, reply keys are not.
  pure def clientRestarted(st: State): State =
    { ...reconnected(st), event: "client restarted",
      pending: if (MUTANT == "keysOnDisk") st.issued else Map() }

  pure def nodeRestarted(st: State, i: str, back: int): State = {
    val base = if (i == "G") reconnected(st) else st
    { ...base, nodes: st.nodes.setBy(i, n => restarted(n, st.now, back)),
      held: if (i == "M") Set() else st.held,
      swallowed: base.swallowed + (if (i == "M") st.held.size() else 0),
      event: "node restarted" }
  }

  // --- Initial states --------------------------------------------------
  pure def start(age: int): State = {
    val node = refresh({ keys: Set(), seen: Map(), window: 0, barred: 0, newest: 0,
                         offset: 0, opens: Map() }, T0)
    val old = age > 1
    { now: T0, nodes: NODES.mapBy(_ => node),
      requests: Set(), toMix: Set(), toGate: Set(), held: Set(), queue: [], session: 1,
      slotDay: T0 / DAY_SECONDS - age, slot: if (old) "written" else "free",
      blob: if (old) 1 else 0, midnight: 0, tokens: 0,
      pending: Map(), next: 1, lastFetch: 0, got: false, closed: false,
      jobs: Map("DEPOSIT" -> { state: if (old) "OK" else "due", at: 0 },
                "ACK_DELETE" -> { state: "none", at: 0 }),
      issued: Map(), used: Set(), accepted: Map(), answers: OPS.mapBy(_ => 0), runs: Map(),
      writes: if (old) 1 else 0, writtenAt: T0, said: if (old) Set(("DEPOSIT", "OK")) else Set(),
      refusals: Set(), okSeen: Set(), owed: Set(), opened: Set(), blobReads: 0, ackFrom: 0,
      accepts: 0, emitted: 0, swallowed: 0, faults: 0, event: "init" }
  }
  action init = {
    nondet age = oneOf(AGES)
    s' = start(age)
  }

  // --- Actions ---------------------------------------------------------
  /// The next instant at which something is due.
  pure def nextEvent(st: State): int = {
    val times = st.held.map(h => h.release)
      .union(st.jobs.keys().filter(o => openJob(st.jobs.get(o))).map(o => st.jobs.get(o).at))
      .union(if (st.got or st.closed) Set() else Set(st.lastFetch + ROTATION))
      .filter(t => t > st.now)
    if (times == Set()) st.now + 7200
    else times.fold(st.now + DAY_SECONDS, (a, t) => if (t < a) t else a)
  }
  val someoneDue = or {
    s.requests != Set(), s.toGate != Set(), s.queue.length() > 0,
    s.held.exists(h => h.release <= s.now), mayStart(s, "DEPOSIT"), mayStart(s, "ACK_DELETE"),
    mayStart(s, "FETCH") and s.now >= s.lastFetch + ROTATION,
  }
  val busy = someoneDue or s.toMix != Set()
  action send = {
    nondet op = oneOf(OPS)
    nondet gap = oneOf(RETRY_GAPS)
    all { mayStart(s, op), s' = requested(s, op, gap) }
  }
  action openAtMailbox(copy: bool): bool = openAtMailboxIn(copy, Set(false))
  /// `rooms`: whether the mailbox may be full.
  action openAtMailboxIn(copy: bool, rooms: Set[bool]): bool = all {
    s.requests != Set(),
    nondet r = oneOf(s.requests)
    nondet hold = oneOf(Set(0, 30, HOLD_MAX))
    nondet full = oneOf(rooms)
    s' = served({ ...s, requests: if (copy) s.requests else s.requests.exclude(Set(r)) }, r, hold, full),
  }
  action openAtMix(copy: bool): bool = all {
    s.toMix != Set(),
    nondet r = oneOf(s.toMix)
    s' = mixed({ ...s, toMix: if (copy) s.toMix else s.toMix.exclude(Set(r)) }, r),
  }
  action openAtGateway(copy: bool): bool = all {
    s.toGate != Set(),
    nondet r = oneOf(s.toGate)
    s' = queued({ ...s, toGate: if (copy) s.toGate else s.toGate.exclude(Set(r)) }, r),
  }
  action open(copy: bool): bool = any { openAtMailbox(copy), openAtMix(copy), openAtGateway(copy) }
  action release = all {
    s.held.exists(h => h.release <= s.now),
    nondet h = oneOf(s.held.filter(h => h.release <= s.now))
    s' = released(s, h),
  }
  action deliver = all {
    s.queue.length() > 0,
    nondet delay = oneOf(ACK_DELAYS)
    s' = delivered(s, s.queue.head().surb, false, delay),
  }
  action wait = {
    nondet dt = oneOf(Set(30, 420, 900, 2400))
    s' = waited(s, dt)
  }
  /// Nothing moves and nothing is due: straight to the next thing that is.
  action rest = all { not(busy), s' = waited(s, nextEvent(s) - s.now) }
  action drop = all {
    or { s.requests != Set(), s.toMix != Set(), s.toGate != Set() },
    any {
      all { s.requests != Set(), nondet r = oneOf(s.requests)
        s' = { ...s, requests: s.requests.exclude(Set(r)), faults: s.faults + 1, event: "lost request" } },
      all { s.toMix != Set(), nondet r = oneOf(s.toMix)
        s' = { ...s, toMix: s.toMix.exclude(Set(r)), faults: s.faults + 1, event: "lost reply" } },
      all { s.toGate != Set(), nondet r = oneOf(s.toGate)
        s' = { ...s, toGate: s.toGate.exclude(Set(r)), faults: s.faults + 1, event: "lost reply" } },
    },
  }
  action alter = all {
    s.toMix != Set(),
    nondet r = oneOf(s.toMix)
    s' = { ...s, toMix: s.toMix.exclude(Set(r)).union(Set({ ...r, intact: false })), event: "altered" },
  }
  /// A hostile mailbox calls a request malformed (SW-037).
  action malform = all {
    s.held != Set(),
    nondet h = oneOf(s.held)
    s' = { ...s, event: "called malformed", held: s.held.exclude(Set(h))
             .union(Set({ ...h, reply: { ...h.reply, answer: "0x80", blob: 0 } })) },
  }
  action close = all { not(s.closed), s' = closing(s) }
  action hostileDeliver = all {
    s.queue.length() > 0,
    nondet label = oneOf(s.pending.keys().union(Set(s.queue.head().surb)))
    nondet again = oneOf(Set(true, false))
    nondet delay = oneOf(ACK_DELAYS)
    s' = delivered(s, label, again, delay),
  }
  /// Another client's SURB, against SW-047: of the next epoch, or with a first
  /// hop that is not an L1 mix. Tag 0 stands for this one frame.
  action forge = all {
    not(s.nodes.get("M").opens.keys().contains(0)), not(s.requests.exists(r => r.surb == 0)),
    val e = sendEpoch(s.now)
    nondet hop = oneOf(Set(true, false))
    s' = { ...s, event: "forged", requests: s.requests.union(Set({ surb: 0, op: "FETCH", epoch: e,
           surbEpoch: if (hop) e + 1 else e, goodHop: hop, session: 0, blob: 0 })) },
  }
  /// A clock can come back wrong by more than SKEW after a reboot.
  action restart = {
    nondet i = oneOf(NODES)
    nondet back = oneOf(Set(0, 20, 600, 3600))
    s' = nodeRestarted(s, i, back)
  }
  /// A running node's clock is set back: the window does not follow it.
  action setBack = {
    nondet i = oneOf(NODES)
    s' = { ...s, nodes: s.nodes.setBy(i, n => refresh({ ...n, offset: n.offset - 240 }, s.now)),
           event: "clock set back" }
  }

  /// Honest actors; frames still take any time and any order.
  action honest = any { send, open(false), release, deliver, wait, rest }
  action hostile = any {
    open(true), openAtMailboxIn(false, Set(true)), drop, alter, malform, hostileDeliver, forge, setBack, restart, close,
    s' = reconnected(s), s' = clientRestarted(s),
  }
  action step = any { honest, honest, honest, hostile }

  // Focused walks, for scenarios that `step` meets rarely.
  /// Overtaking: the response to a try waits at the mix until the response to a
  /// later try of the same command has been used.
  action crossing = {
    val ready = s.toMix.filter(r => s.issued.keys().exists(i => and {
      s.issued.get(i).op == s.issued.get(r.surb).op, i < r.surb or s.used.contains(i),
      i != r.surb }))
    any {
      send, openAtMailbox(false), release, openAtGateway(false), deliver,
      all { not(someoneDue), ready == Set(), s' = waited(s, nextEvent(s) - s.now) },
      all { ready != Set(), nondet r = oneOf(ready)
        s' = mixed({ ...s, toMix: s.toMix.exclude(Set(r)) }, r) },
    }
  }
  /// Copied frames against restarting nodes.
  action reboots = any {
    send, openAtMailbox(true), release, openAtMix(true), restart, s' = waited(s, 900),
  }
  /// Copied frames against a clock that steps back while the node runs.
  action backwards = any { send, openAtMailbox(true), setBack, s' = waited(s, 900) }
  /// A gateway that repeats and relabels what it delivers.
  action relay = any {
    send, open(false), release, alter, hostileDeliver, hostileDeliver, s' = waited(s, 420),
  }
  /// Closing at any moment.
  action leaving = any { crossing, crossing, crossing, close }
  /// One DEPOSIT, a retry 40 minutes later, and midnight two minutes after that.
  /// The mailbox may be full.
  action midnight = any {
    all { mayStart(s, "DEPOSIT"), s' = requested(s, "DEPOSIT", 2400) },
    openAtMailboxIn(false, Set(false, true)), openAtMix(false), openAtGateway(false), release, deliver, s' = waited(s, if (s.now == T0) 2400 else 420),
  }

  // --- P11: frames move at once, at most FAULTS faults ------------------
  action fair = any {
    send, open(false), release, deliver, rest,
    all { s.faults < FAULTS, any {
      drop, close,
      nondet i = oneOf(NODES)
      s' = { ...nodeRestarted(s, i, 0), faults: s.faults + 1 },
      s' = { ...reconnected(s), faults: s.faults + 1 },
    } },
  }
  /// A restart closes the open epochs for up to 3900 s: it can cost a try in
  /// flight, one at +2400 and the longest gap after it.
  pure val SLACK = (FAULTS + 1) * (2400 + 7200 + HOLD_MAX)

  // --- Properties ------------------------------------------------------
  /// SW-038: at most one accepted response for a SURB.
  val P1_oneReplyPerSurb = s.accepted.keys().forall(i => s.accepted.get(i) <= 1)
  /// SW-041, SW-042, traps D03, D14: no node opens a frame twice, so a replayed
  /// request runs its command once.
  val P1_noFrameOpensTwice = and {
    s.nodes.keys().forall(i => s.nodes.get(i).opens.keys().forall(t => s.nodes.get(i).opens.get(t) <= 1)),
    s.runs.keys().forall(i => s.runs.get(i) <= 1),
  }
  /// SW-038: keys go at the first DELIVER, readable or not, and stay gone.
  val P2_keysGoAtFirstUse = s.used.intersect(s.pending.keys()) == Set()
  /// Sections 6.3, 6.5, SW-037: the client believes only what the mailbox said
  /// about that very command.
  val P3_outcomeIsTheMailbox = and {
    s.jobs.keys().forall(op => {
      val state = s.jobs.get(op).state
      state == "OK" or state == "REFUSED" implies s.said.contains((op, state))
    }),
    s.opened == Set() or s.opened == Set(s.blob),
  }
  /// SW-065, SW-052: one blob, one token, and no try is refused for a blob already
  /// written, whatever the day and the room left.
  val P4_depositOnce = and { s.tokens <= 1, s.writes <= 1, s.refusals == Set() }
  /// SW-061, trap M04: no deletion of a blob nobody opened.
  val P5_deleteOnlyWhatWasRead = and {
    s.jobs.get("ACK_DELETE").state != "none" implies s.opened != Set(),
    s.slot == "pending" or s.slot == "deleted" implies s.opened == Set(s.blob),
  }
  /// SW-088: once OK, always OK.
  val P6_okIsFinal = s.okSeen.forall(op => s.jobs.get(op).state == "OK")
  /// SW-020, SW-022: key and set together, at most two epochs.
  val P7_keyWithItsSet = s.nodes.keys().forall(i => {
    val n = s.nodes.get(i)
    n.keys == n.seen.keys() and n.keys.size() <= 2
  })
  /// SW-043: each frame a node sends is owed to one it opened.
  val P8_discardsAreSilent =
    s.emitted + s.held.size() + s.queue.length() + s.swallowed == s.accepts
  /// SW-088, SW-061: a scheduled ACK_DELETE and a sent DEPOSIT stay on disk
  /// until their first answer or their end, whatever is closed or restarted.
  val P9_closingStopsNothing = s.owed.forall(op => openJob(s.jobs.get(op)))
  /// Section 6.5: a response carries the epoch of its SURB.
  val P10_replyKeepsEpoch = s.toMix.union(s.toGate).forall(r => headerOpens(s, r))
  /// SW-047: a request with a bad SURB runs nothing.
  val P12_deadSurbRunsNothing = not(s.runs.keys().contains(0))
  /// SW-088: once the blob is opened, no response undoes it or is used again.
  val P13_nothingChangesOnceOpened = s.opened != Set() implies s.got and s.blobReads == 1
  /// Every request ends, as deadlines, under `fair` only (SW-083, SW-088).
  val P11_everyRequestEnds = and {
    s.jobs.get("DEPOSIT").state != "sent" or s.now <= T0 + SLACK,
    s.writes > 0 and not(s.closed) and s.slot != "expired" and s.next <= MAX_SURBS implies
      s.opened != Set() or s.now <= s.writtenAt + SLACK,
    openJob(s.jobs.get("ACK_DELETE")) implies s.now <= s.ackFrom + SLACK,
  }
  val all_properties = and {
    P1_oneReplyPerSurb, P1_noFrameOpensTwice, P2_keysGoAtFirstUse, P3_outcomeIsTheMailbox,
    P4_depositOnce, P5_deleteOnlyWhatWasRead, P6_okIsFinal, P7_keyWithItsSet,
    P8_discardsAreSilent, P9_closingStopsNothing, P10_replyKeepsEpoch, P12_deadSurbRunsNothing,
    P13_nothingChangesOnceOpened,
  }

  // --- Limits: what the RFC does not promise ----------------------------
  /// A command can run although its response never comes.
  val L_silenceMeansNotDone = s.event == "retry" implies s.jobs.keys().forall(op =>
    s.jobs.get(op).state == "sent" implies not(s.said.contains((op, "OK"))))

  // --- Witnesses: each must be violated ---------------------------------
  val W_allDone = not(s.jobs.get("ACK_DELETE").state == "OK" and s.slot == "deleted")
  val W_depositCrossed = s.answers.get("DEPOSIT") < 2
  val W_ackCrossed = s.answers.get("ACK_DELETE") < 2
  val W_lateMiss = s.event != "late MISS"
  val W_secondCopy = s.event != "second copy"
  val W_lateRefused = s.event != "late REFUSED"
  /// A retry of a written blob, after the last day of SW-023.
  val W_retryAfterLastDay = not(s.slot == "written" and not(dayAccepted(s.slotDay, s.now))
    and s.requests.exists(r => r.op == "DEPOSIT"))
  val W_okAfterRefused = not(s.event == "OK" and s.said.contains(("DEPOSIT", "REFUSED"))
    and s.answers.get("DEPOSIT") == 2)
  val W_refused = s.jobs.get("DEPOSIT").state != "REFUSED"
  val W_depositWiped = s.jobs.get("DEPOSIT").state != "wiped"
  val W_missThenWritten = not(s.answers.get("FETCH") > 0 and s.opened == Set() and s.slot == "written")
  /// Both jobs, finished after the closing.
  val W_ackAfterClosing = not(s.closed and s.event == "OK" and s.jobs.get("ACK_DELETE").state == "OK")
  val W_retryAfterClosing = not(s.closed and s.event == "retry")
  val W_malformed = s.event != "malformed"
  val W_closedSession = s.event != "closed session"
  val W_queueFull = s.event != "queue full"
  val W_unreadable = s.event != "unreadable"
  val W_unknownSurb = s.event != "unknown SURB"
  val W_deadSurb = s.event != "dead SURB"
  /// A copy of a frame opened before the restart is refused while the clock
  /// still says that its epoch is open.
  pure def refusedOnlyByRestart(st: State, i: str, frames: Set[{ epoch: int, surb: int }]): bool = {
    val n = st.nodes.get(i)
    frames != Set() and frames.forall(f => and {
      n.opens.keys().contains(f.surb), f.epoch <= n.barred, isOpen(f.epoch, st.now + n.offset) })
  }
  val W_requestReplayedAfterRestart = not(s.event == "request discarded" and
    refusedOnlyByRestart(s, "M", s.requests.map(r => { epoch: r.epoch, surb: r.surb })))
  val W_replyReplayedAfterRestart = not(s.event == "reply discarded at mix" and
    refusedOnlyByRestart(s, "X", s.toMix.map(r => { epoch: r.epoch, surb: r.surb })))
  val W_keysExpired = not(s.issued.keys().exists(i =>
    not(s.pending.keys().contains(i)) and not(s.used.contains(i))) and s.event == "wait")
  /// SW-061: the ACK_DELETE runs on a later day than the read.
  val W_ackAfterMidnight = not(s.slot == "pending" and s.midnight > T0 / DAY_SECONDS + 2)
  /// Two epochs in use at one node.
  val W_twoEpochs = s.nodes.keys().forall(i => s.nodes.get(i).seen.keys()
    .filter(e => s.nodes.get(i).seen.get(e) != Set()).size() < 2)
  val W_doneDespiteFaults = not(s.jobs.get("ACK_DELETE").state == "OK" and s.faults == FAULTS)
}

module replies {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(0, 1, 13), MUTANT = "none").*
}

/// The last day on which the mailbox takes the DEPOSIT.
module replies_last_day {
  import surb_replies(MAX_SURBS = 12, FAULTS = 1, AGES = Set(1), MUTANT = "none").*
}
