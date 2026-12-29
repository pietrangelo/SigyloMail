// -*- mode: Bluespec; -*-
//
// Replies through single-use reply blocks (SURB): the state machine of the
// design (surb-state-machine.md, surb-v3.md), checked before any code exists.
// RFC 0001 sections 5.1, 6.5, 6.7, 8, 10 and 14.
//
// One client works on one slot of a dummy flow (SW-082), so it is writer and
// reader: DEPOSIT, FETCH, then ACK_DELETE 1 to 24 hours later (D10). Each may
// be retried, always in a new frame with a new SURB. Three nodes hold a key
// and a replay set: the mailbox edge "M", one mix "X" on the way back, the
// return gateway "G". The network, and in `deliver` a hostile gateway, copies,
// delays, drops, reorders, alters and relabels.
//
// Left out: the mixes on the way in and two of the three on the way back (the
// same rule as X), link rates, clock skew and exact margins (surb_timing.qnt),
// the second replica (slot model), the replay set's capacity and storage
// (replay model). A slot of the sending schedule is shown only when it carries
// one of the three commands; otherwise it carries cover traffic.
//
// Cryptography is an oracle: a header opens only at its node and epoch, a
// payload opens only with the keys of its own SURB. The model says nothing
// about cryptography or statistical anonymity (finding F1 of the design), and
// its exploration is bounded.
module surb_replies {
  // --- Parameters ------------------------------------------------------
  /// Most SURBs the client creates in a run.
  const MAX_SURBS: int
  /// Faults allowed to the `fair` step, for property 11.
  const FAULTS: int
  /// "none", or an injected bug: see surb_replies_mutants.qnt.
  const MUTANT: str

  pure val EPOCH_SECONDS = 3600
  pure val EPOCH_TOLERANCE_SECONDS = 900
  pure val SENDER_LEAD_SECONDS = 600
  pure val DAY_SECONDS = 86400
  /// D4: life of the reply keys after the end of the epoch window.
  pure val REPLY_KEYS = 10800
  /// D12: longest wait of a reply at the mailbox.
  pure val HOLD_MAX = 120
  /// SW-081 allows 200 frames; here only "full" and "not full" matter.
  pure val QUEUE_MAX = 1
  /// D11: 40 to 120 minutes.
  pure val RETRY_GAPS = Set(2400, 4000, 7200)
  /// D10: 1 to 24 hours.
  pure val ACK_DELAYS = Set(3600, 30000, 86400)
  /// 20 minutes before the window of epoch 48 opens, half an hour before midnight.
  pure val T0 = 2 * DAY_SECONDS - 2100
  pure val OPS = Set("DEPOSIT", "FETCH", "ACK_DELETE")
  pure val NODES = Set("M", "X", "G")

  // --- State -----------------------------------------------------------
  /// A request frame, its SURB inside. `surb` also stands for the replay tags
  /// of the headers: a new SURB travels in a new frame (SW-033).
  type Request = { surb: int, op: str, epoch: int, surbEpoch: int, session: int }
  /// A reply frame. `intact`: nobody altered the payload.
  type Reply = { surb: int, epoch: int, session: int, answer: str, intact: bool }
  /// `newest` is on disk, the rest in memory. `barred`: epochs up to this one
  /// are refused since the last restart. `opens` is ghost: openings per tag.
  type Node = { keys: Set[int], seen: int -> Set[int], window: int, barred: int,
                newest: int, offset: int, opens: int -> int }
  type Entry = { epoch: int, op: str }
  type State = {
    now: int, nodes: str -> Node,
    // In flight: to the mailbox, to the mix, to the gateway.
    requests: Set[Request], toMix: Set[Reply], toGate: Set[Reply],
    // Mailbox. Slot: free, written, pending (deletion), deleted, expired.
    slot: str, midnight: int, expiry: int, tokens: int,
    held: Set[{ reply: Reply, release: int }],
    // Gateway.
    session: int, queue: List[Reply],
    // Client. `pending` lives in memory only. An ackAt of 0 means none.
    pending: int -> Entry, next: int, retryAt: str -> int,
    stored: bool, got: bool, ackAt: int, acked: bool,
    // Ghosts: only the properties and the witnesses read them.
    issued: int -> Entry, used: Set[int], accepted: int -> int, answers: str -> int,
    runs: int -> int, wrote: bool, everGot: bool, blobOpens: int, refused: bool,
    misfiled: bool, deadRan: bool,
    opened: int, emitted: int, swallowed: int, slots: int, sent: int,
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
  pure def newestOpenAt(t: int): int = openAt(t).fold(0, (a, e) => max2(a, e))

  // --- Node (section 6.7) ----------------------------------------------
  pure def bump(m: int -> int, k: int): int -> int =
    if (m.keys().contains(k)) m.set(k, m.get(k) + 1) else m.put(k, 1)

  /// Moves the window forward: closed epochs lose key and set together, new
  /// ones get both (SW-022).
  pure def refresh(n: Node, now: int): Node = {
    val w = max2(n.window, now + n.offset)
    val live = openAt(w).filter(e => e > n.barred)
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
  pure def register(n: Node, epoch: int, tag: int): Node = { ...n,
    seen: if (n.seen.keys().contains(epoch)) n.seen.setBy(epoch, old => old.union(Set(tag))) else n.seen,
    newest: max2(n.newest, epoch), opens: bump(n.opens, tag) }

  // --- Whole-state steps, one per atomic step of an actor --------------
  /// A discarded frame, anywhere (SW-043): nothing leaves because of it.
  pure def discarded(st: State, why: str): State =
    { ...st, emitted: st.emitted + (if (MUTANT == "errorFrame") 1 else 0), event: why }

  /// Time passes: windows, reply keys, midnight (SW-062) and expiry (SW-023).
  pure def waited(st: State, dt: int): State = {
    val t = st.now + dt
    val today = t / DAY_SECONDS
    { ...st, now: t, event: "wait",
      nodes: st.nodes.keys().mapBy(i => refresh(st.nodes.get(i), t)),
      pending: st.pending.keys()
        .filter(i => t < windowEnd(st.pending.get(i).epoch) + REPLY_KEYS)
        .mapBy(i => st.pending.get(i)),
      slot: if (today >= st.expiry) "expired"
            else if (st.slot == "pending" and today >= st.midnight) "deleted" else st.slot }
  }

  pure def wants(st: State, op: str): bool =
    if (op == "DEPOSIT") not(st.stored)
    else if (op == "FETCH") not(st.got)
    else st.ackAt > 0 and st.now >= st.ackAt and not(st.acked)

  pure def dueAt(st: State, op: str): bool = and {
    wants(st, op), st.now >= st.retryAt.get(op),
    not(MUTANT == "neverRetries" and st.retryAt.get(op) > 0),
  }

  /// The client uses one slot of its schedule for a request, first or repeated.
  /// A mutant sends again the very frame it sent before.
  pure def requested(st: State, op: str, gap: int): State = {
    val e = sendEpoch(st.now)
    val old = st.issued.keys().filter(i => st.issued.get(i).op == op)
    val again = MUTANT == "sameFrameAgain" and old != Set()
    val id = if (again) old.fold(0, (a, i) => max2(a, i)) else st.next
    val entry = if (again) st.issued.get(id) else { epoch: e, op: op }
    { ...st, next: if (again) st.next else st.next + 1,
      requests: st.requests.union(Set({ surb: id, op: op, epoch: entry.epoch,
                                        surbEpoch: entry.epoch, session: st.session })),
      pending: st.pending.put(id, entry), issued: st.issued.put(id, entry),
      retryAt: st.retryAt.set(op, st.now + gap),
      slots: st.slots + 1, sent: st.sent + 1,
      event: if (old != Set()) "retry" else "request" }
  }

  /// Outcome and effect of a command: the reply path's share of section 8.
  pure def command(st: State, op: str): { answer: str, slot: str, tokens: int } =
    if (op == "DEPOSIT") {
      if (st.slot == "expired" or (MUTANT == "tokenBeforeSlot" and st.tokens > 0))
        { answer: "REFUSED", slot: st.slot, tokens: st.tokens }
      else if (st.slot == "free") { answer: "OK", slot: "written", tokens: st.tokens + 1 }
      else { answer: "OK", slot: st.slot,
             tokens: st.tokens + (if (MUTANT == "retryPaysAgain") 1 else 0) }
    } else if (op == "FETCH")
      { answer: if (st.slot == "written" or st.slot == "pending") "BLOB" else "MISS",
        slot: st.slot, tokens: st.tokens }
    else { answer: "OK", slot: if (st.slot == "written") "pending" else st.slot, tokens: st.tokens }

  /// The mailbox opens a request: tag, D1 (and D2, the same outcome), command,
  /// then the wait of D12.
  pure def served(st: State, r: Request, hold: int): State = {
    val m = st.nodes.get("M")
    if (not(accepts(m, r.epoch, r.surb))) discarded(st, "request discarded")
    else {
      val dead = r.epoch != r.surbEpoch
      val exec = not(dead) or MUTANT == "runsBeforeChecking"
      val c = command(st, r.op)
      val reply = { surb: r.surb, epoch: r.surbEpoch, session: r.session, answer: c.answer, intact: true }
      val opened = { ...st, nodes: st.nodes.set("M", register(m, r.epoch, r.surb)), opened: st.opened + 1,
        slot: if (exec) c.slot else st.slot, tokens: if (exec) c.tokens else st.tokens,
        midnight: if (exec and c.slot == "pending" and st.slot == "written")
          st.now / DAY_SECONDS + 1 else st.midnight,
        runs: if (exec) bump(st.runs, r.surb) else st.runs,
        deadRan: st.deadRan or (dead and exec),
        wrote: st.wrote or (exec and st.slot == "free" and c.slot == "written") }
      if (dead) discarded({ ...opened, swallowed: st.swallowed + 1 }, "dead SURB")
      else { ...opened, held: st.held.union(Set({ reply: reply, release: st.now + hold })),
             event: "served" }
    }
  }

  pure def released(st: State, h: { reply: Reply, release: int }): State =
    { ...st, held: st.held.exclude(Set(h)), toMix: st.toMix.union(Set(h.reply)),
      emitted: st.emitted + 1, event: "released" }

  /// A mix opens a reply and passes it on; its delay is part of the transit.
  pure def mixed(st: State, r: Reply): State = {
    val x = st.nodes.get("X")
    if (not(accepts(x, r.epoch, r.surb))) discarded(st, "reply discarded at mix")
    else { ...st, nodes: st.nodes.set("X", register(x, r.epoch, r.surb)),
           toGate: st.toGate.union(Set(r)), opened: st.opened + 1, emitted: st.emitted + 1,
           event: "mixed" }
  }

  /// The gateway opens layer 4. It cannot check the payload (section 6.3).
  pure def queued(st: State, r: Reply): State = {
    val g = st.nodes.get("G")
    if (not(accepts(g, r.epoch, r.surb))) discarded(st, "reply discarded at gateway")
    else {
      val opened = { ...st, nodes: st.nodes.set("G", register(g, r.epoch, r.surb)), opened: st.opened + 1 }
      if (r.session != st.session) discarded({ ...opened, swallowed: st.swallowed + 1 }, "closed session")
      else if (st.queue.length() >= QUEUE_MAX) discarded({ ...opened, swallowed: st.swallowed + 1 }, "queue full")
      else { ...opened, queue: st.queue.append(r), event: "queued" }
    }
  }

  /// The client handles a DELIVER: the keys go first, then the payload is
  /// opened (D4, SW-038). `label` is the surb_id the gateway wrote on it.
  pure def handled(st: State, r: Reply, label: int, ackDelay: int): State = {
    if (not(st.pending.keys().contains(label))) { ...st, event: "unknown SURB" }
    else {
      val opens = r.intact and r.surb == label
      val op = st.pending.get(label).op
      val keep = MUTANT == "keysKept" or (MUTANT == "keysGoIfOpened" and not(opens))
      val burnt = { ...st, used: st.used.union(Set(label)),
        pending: if (keep) st.pending
                 else st.pending.keys().exclude(Set(label)).mapBy(i => st.pending.get(i)) }
      if (not(opens) and MUTANT != "zerosUnchecked") {
        // A mutant repeats at once instead of waiting for its schedule (SW-080).
        if (MUTANT == "retryAtOnce") { ...burnt, sent: st.sent + 1, event: "unreadable" }
        else { ...burnt, event: "unreadable" }
      } else {
        val blob = op == "FETCH" and r.answer == "BLOB"
        val news = blob and (not(st.got) or MUTANT == "opensTwice")
        val badAck = MUTANT == "ackAfterMiss" and op == "FETCH" and st.ackAt == 0
        { ...burnt, accepted: bump(st.accepted, label),
          answers: st.answers.setBy(op, n => n + 1),
          misfiled: st.misfiled or r.surb != label,
          stored: st.stored or (op == "DEPOSIT" and r.answer == "OK"),
          refused: st.refused or (op == "DEPOSIT" and r.answer == "REFUSED"),
          got: if (op == "FETCH" and MUTANT == "lastAnswerWins") blob else st.got or blob,
          everGot: st.everGot or blob, blobOpens: st.blobOpens + (if (news) 1 else 0),
          ackAt: if (news or badAck) st.now + ackDelay else st.ackAt,
          acked: st.acked or (op == "ACK_DELETE" and r.answer == "OK"),
          event: if (op == "FETCH" and st.got and r.answer == "MISS") "late MISS" else "accepted" }
      }
    }
  }

  /// The head of the queue leaves. A hostile gateway may keep it (`again`) or
  /// change its surb_id.
  pure def delivered(st: State, label: int, again: bool, ackDelay: int): State = {
    val after = handled(st, st.queue.head(), label, ackDelay)
    if (again) after
    else { ...after, queue: st.queue.tail(), emitted: st.emitted + 1 }
  }

  /// A new connection: new session_id (D8), the old queue is gone.
  pure def reconnected(st: State): State =
    { ...st, session: st.session + 1, queue: [], swallowed: st.swallowed + st.queue.length(),
      event: "reconnected" }

  /// The client restarts: commands and results are on disk, reply keys are not.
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
  pure def start(old: bool, expiry: int): State = {
    val node = refresh({ keys: Set(), seen: Map(), window: 0, barred: 0, newest: 0,
                         offset: 0, opens: Map() }, T0)
    { now: T0, nodes: NODES.mapBy(_ => node),
      requests: Set(), toMix: Set(), toGate: Set(), held: Set(), queue: [], session: 1,
      slot: if (old) "written" else "free", midnight: 0, expiry: expiry, tokens: 0,
      pending: Map(), next: 1, retryAt: OPS.mapBy(_ => 0),
      stored: old, got: false, ackAt: 0, acked: false,
      issued: Map(), used: Set(), accepted: Map(), answers: OPS.mapBy(_ => 0), runs: Map(),
      wrote: old, everGot: false, blobOpens: 0, refused: false, misfiled: false, deadRan: false,
      opened: 0, emitted: 0, swallowed: 0, slots: 0, sent: 0, faults: 0, event: "init" }
  }
  /// Either a free slot of today, or a blob written 13 days ago that expires
  /// at the second midnight from now.
  action init = {
    nondet old = oneOf(Set(true, false))
    s' = start(old, T0 / DAY_SECONDS + (if (old) 2 else 15))
  }

  // --- Actions ---------------------------------------------------------
  pure def nextEvent(st: State): int = {
    val times = st.held.map(h => h.release)
      .union(OPS.filter(o => o != "ACK_DELETE" and wants(st, o)).map(o => st.retryAt.get(o)))
      .union(if (st.ackAt > 0 and not(st.acked)) Set(max2(st.ackAt, st.retryAt.get("ACK_DELETE"))) else Set())
      .filter(t => t > st.now)
    if (times == Set()) st.now + 7200
    else times.fold(st.now + DAY_SECONDS, (a, t) => if (t < a) t else a)
  }
  val busy = or {
    s.requests != Set(), s.toMix != Set(), s.toGate != Set(), s.queue.length() > 0,
    s.held.exists(h => h.release <= s.now), OPS.exists(o => dueAt(s, o)),
  }
  action send = {
    nondet op = oneOf(OPS)
    nondet gap = oneOf(RETRY_GAPS)
    all { dueAt(s, op), s.next <= MAX_SURBS, s' = requested(s, op, gap) }
  }
  action openAtMailbox(copy: bool): bool = all {
    s.requests != Set(),
    nondet r = oneOf(s.requests)
    nondet hold = oneOf(Set(0, 30, HOLD_MAX))
    s' = served({ ...s, requests: if (copy) s.requests else s.requests.exclude(Set(r)) }, r, hold),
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
    nondet dt = oneOf(Set(30, 120, 900, 2400))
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
  action hostileDeliver = all {
    s.queue.length() > 0,
    nondet label = oneOf(s.pending.keys().union(Set(s.queue.head().surb)))
    nondet again = oneOf(Set(true, false))
    nondet delay = oneOf(ACK_DELAYS)
    s' = delivered(s, label, again, delay),
  }
  /// Another client asks with a SURB of the next epoch, against D1.
  action forge = all {
    // Tag 0 stands for this one frame.
    not(s.nodes.get("M").opens.keys().contains(0)), not(s.requests.exists(r => r.surb == 0)),
    val e = sendEpoch(s.now)
    s' = { ...s, event: "forged",
           requests: s.requests.union(Set({ surb: 0, op: "FETCH", epoch: e, surbEpoch: e + 1, session: 0 })) },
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
    open(true), drop, alter, hostileDeliver, forge, setBack, restart,
    s' = reconnected(s), s' = clientRestarted(s),
  }
  action step = any { honest, honest, honest, hostile }

  /// Focused walks, for scenarios that `step` meets rarely.
  /// Overtaking: the reply to a first try waits at the mix until the reply to
  /// a retry of the same command has been used.
  action crossing = {
    val ready = s.toMix.filter(r => s.issued.keys().exists(i => and {
      s.issued.get(i).op == s.issued.get(r.surb).op, i < r.surb or s.used.contains(i),
      i != r.surb }))
    val moving = or {
      s.requests != Set(), ready != Set(), s.toGate != Set(), s.queue.length() > 0,
      s.held.exists(h => h.release <= s.now), OPS.exists(o => dueAt(s, o)),
    }
    any {
      send, openAtMailbox(false), release, openAtGateway(false), deliver,
      all { not(moving), s' = waited(s, nextEvent(s) - s.now) },
      all { ready != Set(), nondet r = oneOf(ready)
        s' = mixed({ ...s, toMix: s.toMix.exclude(Set(r)) }, r) },
    }
  }
  /// Copied frames against restarting nodes.
  action reboots = any {
    send, openAtMailbox(true), release, openAtMix(true), restart, s' = waited(s, 900),
  }

  // --- Property 11: frames move at once, at most FAULTS faults ----------
  action fair = {
    any {
      send, open(false), release, deliver, rest,
      all { s.faults < FAULTS, any {
        drop,
        nondet i = oneOf(NODES)
        s' = { ...nodeRestarted(s, i, 0), faults: s.faults + 1 },
        s' = { ...reconnected(s), faults: s.faults + 1 },
      } },
    }
  }
  /// A restart closes the open epochs for up to 3900 s: it can cost a try in
  /// flight, one at +2400 and the longest gap after it. HOLD_MAX once a try.
  pure val SLACK = FAULTS * (2400 + 7200) + 2 * (FAULTS + 1) * (7200 + HOLD_MAX)

  // --- Properties ------------------------------------------------------
  /// Property 1, SW-038: at most one accepted reply for a SURB.
  val P1_oneReplyPerSurb = s.accepted.keys().forall(i => s.accepted.get(i) <= 1)
  /// Property 1 at the nodes, SW-041, SW-042, traps D03, D14: no node opens a
  /// frame twice, so a replayed request runs its command once.
  val P1_noFrameOpensTwice = and {
    s.nodes.keys().forall(i => s.nodes.get(i).opens.keys().forall(t => s.nodes.get(i).opens.get(t) <= 1)),
    s.runs.keys().forall(i => s.runs.get(i) <= 1),
  }
  /// Property 2, D4: keys go at the first use, readable or not, and stay gone.
  val P2_keysGoAtFirstUse = s.used.intersect(s.pending.keys()) == Set()
  /// Property 3, section 6.5: a reply answers only the request that made its SURB.
  val P3_replyMatchesRequest = not(s.misfiled)
  /// Property 4, section 8.1: one blob, one token, and OK to every try.
  val P4_depositOnce = and {
    s.tokens <= 1, not(s.refused), s.stored implies s.wrote,
  }
  /// Property 5, SW-061, trap M04: no deletion of a blob nobody opened.
  val P5_deleteOnlyWhatWasRead = and {
    s.ackAt > 0 implies s.everGot,
    s.slot == "pending" or s.slot == "deleted" implies s.everGot,
  }
  /// Property 6: a late reply takes nothing back, and a second copy of the blob
  /// is not opened again (the ratchet has already used its key).
  val P6_lateReplyIsHarmless = s.everGot implies (s.got and s.blobOpens == 1)
  /// Property 7, SW-020, SW-022: key and set together, at most two epochs.
  val P7_keyWithItsSet = s.nodes.keys().forall(i => {
    val n = s.nodes.get(i)
    n.keys == n.seen.keys() and n.keys.size() <= 2
  })
  /// Property 8, SW-043, SW-080: each frame a node sends is owed to one it
  /// opened, and the client sends only on its schedule.
  val P8_discardsAreSilent = and {
    s.emitted + s.held.size() + s.queue.length() + s.swallowed == s.opened,
    s.sent == s.slots,
  }
  /// D1 and D2, second row of the table: a request with a bad SURB runs nothing.
  val P12_deadSurbRunsNothing = not(s.deadRan)
  /// Property 11 as a deadline, under `fair` only.
  val P11_everyRequestEnds = and {
    s.stored or s.now <= T0 + SLACK,
    s.got or s.now <= T0 + 2 * SLACK,
    s.acked or s.ackAt == 0 or s.now <= s.ackAt + SLACK,
  }
  val all_properties = and {
    P1_oneReplyPerSurb, P1_noFrameOpensTwice, P2_keysGoAtFirstUse, P3_replyMatchesRequest,
    P4_depositOnce, P5_deleteOnlyWhatWasRead, P6_lateReplyIsHarmless, P7_keyWithItsSet,
    P8_discardsAreSilent, P12_deadSurbRunsNothing,
  }

  // --- Declared limits --------------------------------------------------
  /// Not promised: a command may run although its reply never comes, so "no
  /// reply" does not mean "not done".
  val L_silenceMeansNotDone =
    s.event == "retry" implies not(s.wrote and not(s.stored))
  /// Property 8 read to the letter: a retry IS a frame sent because of a
  /// failure. Only its instant is independent of it.
  val L_noFrameAfterFailure = s.event != "retry"

  // --- Witnesses: each must be violated ---------------------------------
  val W_allDone = not(s.acked and s.slot == "deleted")
  val W_depositCrossed = s.answers.get("DEPOSIT") < 2
  val W_fetchCrossed = s.blobOpens == 0 or s.answers.get("FETCH") < 2
  val W_ackCrossed = s.answers.get("ACK_DELETE") < 2
  val W_lateMiss = s.event != "late MISS"
  val W_missThenWritten = not(s.answers.get("FETCH") > 0 and not(s.got) and s.slot == "written")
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
  /// The mailbox forgets a reply it holds; the command has run.
  val W_heldReplyLost = not(s.event == "node restarted" and s.wrote and not(s.stored)
    and s.held == Set() and s.toMix == Set() and s.toGate == Set() and s.queue == [])
  val W_keysExpired = not(s.issued.keys().exists(i =>
    not(s.pending.keys().contains(i)) and not(s.used.contains(i))) and s.event == "wait")
  /// D10: the ACK_DELETE runs on a later day than the read, or on an expired slot.
  val W_ackAfterMidnight = not(s.slot == "pending" and s.midnight > T0 / DAY_SECONDS + 2)
  val W_ackAfterExpiry = not(s.acked and s.slot == "expired" and s.midnight == 0)
  /// Two epochs in use at one node.
  val W_twoEpochs = s.nodes.keys().forall(i => s.nodes.get(i).seen.keys()
    .filter(e => s.nodes.get(i).seen.get(e) != Set()).size() < 2)
  val W_doneDespiteFaults = not(s.acked and s.faults == FAULTS)
}

module replies {
  import surb_replies(MAX_SURBS = 12, FAULTS = 2, MUTANT = "none").*
}

/// For Apalache: few SURBs.
module replies_small {
  import surb_replies(MAX_SURBS = 3, FAULTS = 1, MUTANT = "none").*
}
