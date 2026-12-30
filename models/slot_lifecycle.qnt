// -*- mode: Bluespec; -*-
//
// The life of a message across its two mailbox replicas (RFC 0001, sections
// 5.2, 7.3, 8.1-8.3, 9.3, 10 and 14). No Rust exists yet: this checks the text.
//
// MODELLED. One flow. The sender's durable outbox and its window of 3, the two
// replicas of every slot, tokens, the 8.1 table, deletion at midnight, marks,
// expiry; the recipient's look-ahead of 3, its ACK queue and its memory of
// `msg_id`. Requests and replies are frames in flight: they may never arrive,
// arrive late (up to 1,200 s) or be repeated in a new frame until the first OK
// or REFUSED (SW-088). Mailboxes may be down, full, or lie. Either client may
// crash. The contact is a hostile sender: it deposits either replica when it
// likes, and probes. An outsider knows only the `slot_id`.
//
// READING CHOSEN where the text leaves a choice: the mailbox ignores the day of
// an ACK_DELETE, since the honest client is the only one here that sends it.
//
// LEFT OUT. Fragments, the share of the 32 slots for copies (SW-077), RESEED, dummy flows, the invitation, SW-013 routing, the
// 32 slots a day of SW-086, a restart of a mailbox, a restore from backup, the
// closing of a contact. Held mail (SW-143): it is acknowledged like any other,
// so `got` counts what is handed over, held or shown. The delays of SW-061 and
// SW-088 are "at any later time", which includes the real ones; only the hour of
// SW-061 after the start of `slot_day + 2` is exact. A DEPOSIT that declares a
// false day names a slot nobody reads (SW-054): that other slot is left out.
//
// CANNOT SHOW. Nothing about cryptography (a capability is held or not, a blob
// opens or not), nor about statistical anonymity. Exploration is bounded.
// Liveness is checked as safety: a message still owed is still readable.
module slot_lifecycle {
  /// Distinct messages the sender wants to deliver, one fragment each.
  const MSGS: int
  /// Slots of one day the model may use (the RFC allows 32).
  const MAX_N: int
  /// How far a client's clock may run ahead of a mailbox's, in seconds.
  const SKEW: int
  /// Replicas (n, mailbox) that take a DEPOSIT, say OK, and never give the blob:
  /// a FETCH gets a MISS, a blob that does not open or a REFUSED.
  const LIARS: Set[(int, int)]
  /// "none", or a bug from slot_lifecycle_mutants.qnt.
  const MUTANT: str

  // --- RFC constants, in seconds and days --------------------------------
  pure val DAY = 86400
  pure val DAY_TOLERANCE = 240        // SW-023, SW-089
  pure val ACK_DELAY_MIN = 3600       // SW-061
  pure val ROOT_GRACE = 43200         // SW-053: R[D] erased at D+1, 12:00
  pure val BLOB_DAYS = 15             // SW-023
  pure val COPY_AFTER = 12            // SW-077
  pure val RESEND_DAYS = 15           // SW-077
  pure val MSG_ID_DAYS = 31           // SW-077
  pure val LOOK_AHEAD = 3             // SW-083 and section 14
  pure val MAX_TRANSIT = 1200         // section 5.1
  pure val MAILBOXES = Set(0, 1)
  /// Instants of a day where a rule changes: 00:00, 12:00, 23:56, 23:58. Each
  /// stands for the interval up to the next one.
  pure def nextInstant(t: int): int = {
    val tod = t % DAY
    t - tod + (if (tod < ROOT_GRACE) ROOT_GRACE
      else if (tod < DAY - 240) DAY - 240
      else if (tod < DAY - 120) DAY - 120 else DAY)
  }
  pure def dayOf(t: int): int = t / DAY

  // --- Types -------------------------------------------------------------
  type Slot = (int, int)              // (slot_day, n)
  type Replica = (int, int, int)      // (slot_day, n, mailbox)
  /// `step` is the ratchet step, `nonce` tells two encryptions apart.
  type Blob = { msg: int, step: int, nonce: int }
  /// A used slot at a mailbox. `gone`: day the deletion takes effect, 0 = none.
  /// `day` is the `slot_day` its DEPOSIT declared.
  type Cell = { deleted: bool, blob: Blob, gone: int, day: int }
  type Frame = { kind: str, who: str, at: Replica, day: int, blob: Blob, token: int,
    sent: int, late: bool }
  /// `late`, for a FETCH: it left when no DEPOSIT could fill the slot any more, by
  /// the reader's clock (SW-089).
  type Reply = { kind: str, at: Replica, ans: str, blob: Blob, sent: int, late: bool }
  type Entry = { msg: int, blob: Blob, ok: Set[int], saved: bool,
    // Ghost: a copy made too early of a message that a mailbox had confirmed.
    hasty: bool }
  type Wrote = { blobs: Set[Blob], times: int, tokens: Set[int], by: str, on: int }
  pure val NO_BLOB = { msg: -1, step: -1, nonce: -1 }
  pure val JUNK = { msg: -2, step: -2, nonce: -2 }

  // --- State -------------------------------------------------------------
  var now: int
  var health: int -> str              // "up", "down" or "full"
  var cells: Replica -> Cell          // no key: free, the mailbox keeps nothing
  var spent: Set[(int, int, int)]     // (slot_day, mailbox, token)
  var frames: Set[Frame]
  var replies: Set[Reply]
  var outbox: Slot -> Entry           // sender's disk
  var depQ: Set[Replica]              // DEPOSITs still without an answer (SW-088)
  var nonces: int                     // fresh randomness
  var opened: Set[Blob]               // recipient's disk, from here down
  var read: Set[Slot]
  var misses: Set[Replica]            // answered MISS to a `late` FETCH (SW-089)
  var seen: int -> int                // msg_id -> day it was opened
  var ackQ: Set[Replica]
  var e2e: Set[int]                   // msg_ids whose E2E confirmation came back
  // Ghosts: history no participant holds.
  var got: int -> int                 // times each msg_id was shown to the user
  var wrote: Replica -> Wrote
  var uploads: Set[(Replica, Blob)]
  var answered: Set[Replica]          // a mailbox answered a DEPOSIT
  var ackDay: Replica -> { day: int, hit: bool }  // first ACK; hit = it found a blob

  def live(r: Replica): bool = r._1 + BLOB_DAYS > dayOf(now)

  // --- Mailbox rules -----------------------------------------------------
  def accepts(d: int, t: int): bool = {
    val tolerance = if (MUTANT == "tolerance_120") 120 else DAY_TOLERANCE
    or { d == dayOf(t), d == dayOf(t) - 1,
      d == dayOf(t) + 1 and t % DAY >= DAY - tolerance and MUTANT != "no_day_tolerance" }
  }
  /// The table of 8.1, in the order of SW-065: "WRITE" is the only outcome with an
  /// effect.
  def decide(f: Frame): str = {
    val isFree = not(f.at.in(cells.keys()))
    val isSpent = (f.day, f.at._3, f.token).in(spent) and MUTANT != "no_spent_check"
    val isFull = health.get(f.at._3) == "full"
    if (f.who == "outsider" and MUTANT != "no_cap_check") "REFUSED"
    // Another day names another slot (SW-054): this one sees nothing.
    else if (f.day != f.at._1 and MUTANT != "day_unbound") "REFUSED"
    else if (MUTANT == "day_before_slot" and not(accepts(f.day, now))) "REFUSED"
    else if (MUTANT == "token_before_slot" and isSpent) "REFUSED"
    else if (MUTANT == "full_before_slot" and isFull) "REFUSED"
    else if (isFree) { if (not(accepts(f.day, now)) or isSpent or isFull) "REFUSED" else "WRITE" }
    else {
      val c = cells.get(f.at)
      if (c.deleted) { if (MUTANT == "deleted_refuses") "REFUSED" else "OK" }
      else if (MUTANT == "pending_as_deleted" and c.gone != 0) "OK"
      else if (c.blob == f.blob) "OK"
      else if (MUTANT == "overwrite") "WRITE" else "REFUSED"
    }
  }
  def fetchAnswer(r: Replica): str =
    if (r.in(cells.keys()) and not(cells.get(r).deleted)) "OK" else "MISS"

  /// Every answer a FETCH can get: only a liar has a choice.
  def answersOf(r: Replica): Set[{ ans: str, blob: Blob }] =
    if ((r._2, r._3).in(LIARS))
      Set({ ans: "MISS", blob: NO_BLOB }, { ans: "OK", blob: JUNK }, { ans: "REFUSED", blob: NO_BLOB })
    else if (fetchAnswer(r) == "OK") Set({ ans: "OK", blob: cells.get(r).blob })
    else Set({ ans: "MISS", blob: NO_BLOB })
  /// SW-089: the response carries no valid blob, whatever it says.
  def isEmpty(ans: str, blob: Blob): bool =
    ans == "MISS" or (MUTANT != "only_miss_counts" and (ans != "OK" or blob.msg < 0))

  /// What a mailbox keeps at time t: midnight deletions, expiry (SW-062, SW-023).
  def sweep(t: int): Replica -> Cell = {
    val life = if (MUTANT == "expires_early") BLOB_DAYS - 1
      else if (MUTANT == "expires_late") BLOB_DAYS + 1 else BLOB_DAYS
    def due(c) = c.gone != 0 and c.gone <= dayOf(t)
    cells.keys().filter(r => cells.get(r).day + life > dayOf(t)
        and not(MUTANT == "no_marker" and due(cells.get(r))))
      .mapBy(r => { val c = cells.get(r)
        if (due(c)) { ...c, deleted: true, blob: NO_BLOB } else c })
  }

  // --- Client rules ------------------------------------------------------
  def firstMissing(ns: Set[int]): int =
    0.to(MAX_N).filter(n => not(n.in(ns)) and 0.to(MAX_N).forall(k => k < n implies k.in(ns)))
      .fold(0, (a, n) => a + n)
  def used(d: int): Set[int] = outbox.keys().filter(s => s._1 == d).map(s => s._2)
  /// SW-089: one OK is enough.
  def confirmed(e: Entry): bool =
    if (MUTANT == "needs_both_oks") e.ok == MAILBOXES else e.ok != Set()
  def windowOpen(d: int): bool = {
    val f = firstMissing(used(d).filter(n => confirmed(outbox.get((d, n)))))
    used(d).size() <= f + LOOK_AHEAD + (if (MUTANT == "window_of_4") 1 else 0)
  }
  /// SW-053, section 14: a slot is first written at most 12 h after its day; a
  /// DEPOSIT already sent is repeated until the end of the day after (SW-088).
  def rootAlive(d: int): bool = now < (d + 1) * DAY + ROOT_GRACE
  def dayOpen(d: int): bool = now < (d + 2) * DAY
  def readOf(d: int): Set[int] = read.filter(s => s._1 == d).map(s => s._2)
  /// SW-083, SW-089: the first counter not read, given what was read and which
  /// replicas answered MISS too late to be filled. A hole below a counter already
  /// read is passed when both did.
  def nextOf(ns: Set[int], ms: Set[(int, int)]): int = {
    val holes = 0.to(MAX_N).filter(n => ns.exists(k => k > n)
      and MAILBOXES.forall(m => (n, m).in(ms)) and MUTANT != "never_passes_holes")
    if (MUTANT == "skips_holes") ns.fold(0, (a, n) => if (n >= a) n + 1 else a)
    else firstMissing(ns.union(holes))
  }
  def missesOf(d: int): Set[(int, int)] =
    misses.filter(r => r._1 == d).map(r => (r._2, r._3))
  def expected(d: int): int = nextOf(readOf(d), missesOf(d))
  /// Counter n and the three after it. Constant bounds, for Apalache.
  def ahead4(n: int): Set[int] =
    0.to(MAX_N + LOOK_AHEAD).filter(k => n <= k and k <= n + LOOK_AHEAD)
  /// SW-089, the end of a day: both replicas of the next counter and of the three
  /// after it are empty for good. The three lost FETCHes are left out.
  def finished(ns: Set[int], ms: Set[(int, int)]): bool = {
    val n = nextOf(ns, ms)
    if (MUTANT == "ends_at_one_miss") MAILBOXES.exists(m => (n, m).in(ms))
    else ahead4(n).filter(k => k < MAX_N).forall(k => MAILBOXES.forall(m => (k, m).in(ms)))
  }
  /// No DEPOSIT can reach a slot of day d any more, on a clock at t (SW-089). An
  /// instant stands for the interval up to the next one.
  def dayOver(d: int, t: int): bool = t > (d + 2) * DAY + DAY_TOLERANCE

  // --- Actions -----------------------------------------------------------
  action init = all {
    now' = DAY,
    health' = MAILBOXES.mapBy(_ => "up"),
    cells' = Map(), spent' = Set(), frames' = Set(), replies' = Set(),
    outbox' = Map(), depQ' = Set(), nonces' = 0,
    opened' = Set(), read' = Set(), misses' = Set(), seen' = Map(), ackQ' = Set(), e2e' = Set(),
    got' = 0.to(MSGS - 1).mapBy(_ => 0),
    wrote' = Map(), uploads' = Set(), ackDay' = Map(), answered' = Set(),
  }

  action keepClock = all { now' = now, health' = health }
  action keepMailbox = all { cells' = cells, spent' = spent, wrote' = wrote, ackDay' = ackDay,
    answered' = answered }
  action keepSender = all { outbox' = outbox, depQ' = depQ, nonces' = nonces, uploads' = uploads, e2e' = e2e }
  action keepRecipient = all {
    opened' = opened, read' = read, misses' = misses, seen' = seen, ackQ' = ackQ, got' = got }

  /// Time moves to an instant t. Frames that would travel too long are lost.
  action moveTo(t: int): bool = all {
    now' = t, health' = health,
    cells' = sweep(t),
    spent' = spent.filter(k =>
      k._1 + (if (MUTANT == "spent_forgotten_early") 0 else 1) >= dayOf(t)),
    frames' = frames.filter(f => t <= nextInstant(f.sent) + MAX_TRANSIT),
    replies' = replies.filter(f => t <= nextInstant(f.sent) + MAX_TRANSIT),
    seen' = {
      val kept = if (MUTANT == "forgets_msg_id") BLOB_DAYS else MSG_ID_DAYS
      seen.keys().filter(m => seen.get(m) + kept > dayOf(t)).mapBy(m => seen.get(m))
    },
    opened' = opened, read' = read, misses' = misses, ackQ' = ackQ, got' = got,
    wrote' = wrote, ackDay' = ackDay, answered' = answered, keepSender,
  }
  action tick = moveTo(nextInstant(now))
  /// Everyone is quiet for days: to the edge of a blob's life; twice, to the edge
  /// of the memory of a `msg_id`.
  action sleep = {
    nondet days = Set(13, 14, 15, 16).oneOf()
    all { dayOf(now) <= 17, moveTo((dayOf(now) + days) * DAY) }
  }
  action environment = {
    nondet m = MAILBOXES.oneOf()
    nondet h = Set("up", "down", "full").oneOf()
    all { now' = now, health' = health.set(m, h), frames' = frames, replies' = replies,
      keepMailbox, keepSender, keepRecipient }
  }

  /// SW-052: blob and ratchet reach the disk in one transaction. A message not
  /// confirmed E2E takes another slot in the two cases of SW-077;
  /// the ratchet step is the size of the outbox, as each encryption makes one.
  action encrypt = {
    nondet ahead = Set(0, SKEW).oneOf()
    nondet m = 0.to(MSGS - 1).oneOf()
    val d = dayOf(now + ahead)
    val n = used(d).size()
    val old = outbox.keys().filter(s => outbox.get(s).msg == m)
    val first = old.fold(d, (a, s) => if (s._1 < a) s._1 else a)
    val noOk = old.forall(s => outbox.get(s).ok == Set())
    val due = or { MUTANT == "resends_daily", noOk,
      d >= first + COPY_AFTER and old.forall(s => s._1 < first + COPY_AFTER) }
    val blob = { msg: m, step: outbox.keys().size(), nonce: nonces }
    all {
      n < MAX_N, windowOpen(d),
      // New messages go out in order; an old one goes out again at most once.
      0.to(MSGS - 1).forall(k => k < m implies outbox.keys().exists(s => outbox.get(s).msg == k)),
      old.size() < 2, not(m.in(e2e)), old.forall(s => not(rootAlive(s._1))),
      old == Set() or due, d <= first + RESEND_DAYS or MUTANT == "resends_forever",
      outbox' = outbox.put((d, n),
        { msg: m, blob: blob, ok: Set(), saved: MUTANT != "saves_after_sending",
          hasty: not(noOk) and d < first + COPY_AFTER }),
      depQ' = depQ.union(MAILBOXES.map(b => (d, n, b))),
      nonces' = nonces + 1, uploads' = uploads, e2e' = e2e,
      frames' = frames, replies' = replies, keepClock, keepMailbox, keepRecipient,
    }
  }
  /// Only the mutant "saves_after_sending" ever needs this second step.
  action save = {
    nondet s = outbox.keys().oneOf()
    all { not(outbox.get(s).saved),
      outbox' = outbox.setBy(s, e => e.with("saved", true)), depQ' = depQ,
      nonces' = nonces, uploads' = uploads, e2e' = e2e,
      frames' = frames, replies' = replies, keepClock, keepMailbox, keepRecipient }
  }
  /// First DEPOSIT or a retry: same blob, new frame. SW-088 keeps the token too;
  /// a second one is explored as well: it must not cost anything.
  action deposit = depositTo(depQ)
  action depositTo(some: Set[Replica]): bool = {
    nondet r = some.oneOf()
    nondet k = Set(0, 1).oneOf()
    val e = outbox.get((r._1, r._2))
    all {
      rootAlive(r._1) or ((r, e.blob).in(uploads) and dayOpen(r._1)),
      frames' = frames.union(Set({ kind: "DEPOSIT", who: "sender", at: r, day: r._1,
        blob: e.blob, token: 2 * r._2 + k, sent: now, late: false })),
      uploads' = uploads.union(Set((r, e.blob))),
      outbox' = outbox, depQ' = depQ, nonces' = nonces, e2e' = e2e,
      replies' = replies, keepClock, keepMailbox, keepRecipient,
    }
  }
  /// Either client restarts from disk. Reply keys lived in memory: its replies in
  /// flight are lost.
  action crash = {
    nondet sender = Set(false, true).oneOf()
    val kept = outbox.keys().filter(s => outbox.get(s).saved)
    all {
      outbox' = if (sender) kept.mapBy(s => outbox.get(s)) else outbox,
      depQ' = if (sender) depQ.filter(r => (r._1, r._2).in(kept)) else depQ,
      ackQ' = if (not(sender) and MUTANT == "acks_in_memory") Set() else ackQ,
      replies' = replies.filter(r => (r.kind != "DEPOSIT") == sender),
      nonces' = nonces, uploads' = uploads, e2e' = e2e, frames' = frames,
      opened' = opened, read' = read, misses' = misses, seen' = seen, got' = got,
      keepClock, keepMailbox,
    }
  }

  /// A mailbox handles one request (8.1, 8.2, 8.3) and answers.
  action serve = {
    nondet f = frames.oneOf()
    val r = f.at
    nondet given = answersOf(r).oneOf()
    val answer = if (f.kind == "DEPOSIT") decide(f)
      else if (f.kind == "FETCH") given.ans
      else "OK"
    val writes = answer == "WRITE"
    val acks = f.kind == "ACK_DELETE" and (f.who != "outsider" or MUTANT == "no_cap_check")
    val known = r.in(cells.keys())
    val hit = known and not(cells.get(r).deleted)
    all {
      health.get(r._3) != "down",
      frames' = frames.exclude(Set(f)),
      replies' = if (f.who.in(Set("sender", "recipient")))
        replies.union(Set({ kind: f.kind, at: r, ans: if (writes) "OK" else answer,
          blob: if (f.kind == "FETCH") given.blob else NO_BLOB,
          sent: now, late: f.late }))
        else replies,
      cells' = if (writes) cells.put(r, { deleted: false, blob: f.blob, gone: 0, day: f.day })
        else if (acks and hit and cells.get(r).gone == 0)
          cells.set(r, if (MUTANT == "deletes_at_once")
              { ...cells.get(r), deleted: true, blob: NO_BLOB, gone: dayOf(now) }
            else { ...cells.get(r), gone: dayOf(now) + 1 })
        else if (acks and not(known) and MUTANT == "marks_empty_slot")
          cells.put(r, { deleted: true, blob: NO_BLOB, gone: dayOf(now), day: f.day })
        else cells,
      // The mutant charges a token for every OK, not only for a write.
      spent' = if (writes or (MUTANT == "retry_pays" and f.kind == "DEPOSIT" and answer == "OK"))
        spent.union(Set((f.day, r._3, f.token))) else spent,
      wrote' = if (writes) {
          val w = if (r.in(wrote.keys())) wrote.get(r) 
            else { blobs: Set(), times: 0, tokens: Set(), by: f.who, on: dayOf(now) }
          wrote.put(r, { ...w, blobs: w.blobs.union(Set(f.blob)), times: w.times + 1,
            tokens: w.tokens.union(Set(f.token)) })
        } else wrote,
      ackDay' = if (acks and not(r.in(ackDay.keys())))
        ackDay.put(r, { day: dayOf(now), hit: hit }) else ackDay,
      answered' = if (f.kind == "DEPOSIT") answered.union(Set(r)) else answered,
      keepClock, keepSender, keepRecipient,
    }
  }

  /// The sender learns the outcome. OK or REFUSED ends the request; an OK that
  /// comes after a REFUSED still counts, the opposite does not (SW-088).
  action hearDeposit = {
    nondet a = replies.filter(r => r.kind == "DEPOSIT").oneOf()
    val s = (a.at._1, a.at._2)
    all {
      replies' = replies.exclude(Set(a)), frames' = frames,
      outbox' = if (a.ans == "OK" and s.in(outbox.keys()))
        outbox.setBy(s, e => { ...e, ok: e.ok.union(Set(a.at._3)) }) else outbox,
      depQ' = depQ.filter(r => r != a.at and not(MUTANT == "stops_after_one_ok"
        and a.ans == "OK" and (r._1, r._2) == s)),
      nonces' = nonces, uploads' = uploads, e2e' = e2e,
      keepClock, keepMailbox, keepRecipient,
    }
  }
  /// The recipient's confirmation (9.3) comes back through the other flow.
  action hearE2E = {
    nondet m = got.keys().filter(k => got.get(k) > 0 and not(k.in(e2e))).oneOf()
    all { e2e' = e2e.union(Set(m)), outbox' = outbox, depQ' = depQ, nonces' = nonces, uploads' = uploads,
      frames' = frames, replies' = replies, keepClock, keepMailbox, keepRecipient }
  }

  /// SW-083: the next expected counter or one of the three after it, on either
  /// replica, for any day still readable.
  action fetch = {
    nondet d = outbox.keys().map(s => s._1).union(Set(dayOf(now))).oneOf()
    nondet k = 0.to(LOOK_AHEAD).oneOf()
    nondet m = MAILBOXES.oneOf()
    nondet ahead = Set(0, SKEW).oneOf()
    val n = expected(d) + k
    all {
      d + BLOB_DAYS > dayOf(now), n < MAX_N, not((d, n).in(read)), not(finished(readOf(d), missesOf(d))),
      frames' = frames.union(Set({ kind: "FETCH", who: "recipient", at: (d, n, m),
        day: d, blob: NO_BLOB, token: 0, sent: now,
        late: dayOver(d, nextInstant(now) + ahead) or MUTANT == "passes_holes_early" })),
      replies' = replies, keepClock, keepMailbox, keepSender, keepRecipient,
    }
  }
  /// Open, deliver, move on and queue both ACKs in one transaction (SW-061).
  action hearFetch = {
    nondet a = replies.filter(r => r.kind == "FETCH").oneOf()
    nondet crashes = Set(false, true).oneOf()
    val s = (a.at._1, a.at._2)
    // SW-088: once a blob of the slot is opened, the other answers change nothing.
    val opens = a.ans == "OK" and a.blob.msg >= 0 and not(s.in(read))
    val both = MAILBOXES.map(m => (s._1, s._2, m))
    val isNew = opens and not(a.blob.msg.in(seen.keys()) and MUTANT != "no_msg_id_check")
      and not(crashes and MUTANT == "opens_then_stores")
    all {
      replies' = replies.exclude(Set(a)), frames' = frames,
      opened' = if (opens) opened.union(Set(a.blob)) else opened,
      read' = if (opens) read.union(Set(s)) else read,
      misses' = if (a.late and isEmpty(a.ans, a.blob)) misses.union(Set(a.at)) else misses,
      ackQ' = if (opens or MUTANT == "acks_after_miss") ackQ.union(
          if (MUTANT == "acks_one_replica") Set(a.at) else both) else ackQ,
      seen' = if (isNew) seen.put(a.blob.msg, dayOf(now)) else seen,
      got' = if (isNew) got.setBy(a.blob.msg, c => c + 1) else got,
      keepClock, keepMailbox, keepSender,
    }
  }
  /// SW-061: at least an hour after the start of `slot_day + 2`, by the clock of a
  /// client that may run ahead; any later time stands for the rest of the delay.
  action ack = {
    nondet r = ackQ.oneOf()
    nondet ahead = Set(0, SKEW).oneOf()
    all { live(r),
      nextInstant(now) + ahead > (r._1 + 2) * DAY + ACK_DELAY_MIN or MUTANT == "acks_same_day",
      frames' = frames.union(Set({ kind: "ACK_DELETE", who: "recipient", at: r,
        day: r._1, blob: NO_BLOB, token: 0, sent: now, late: false })),
      replies' = replies, keepClock, keepMailbox, keepSender, keepRecipient }
  }
  action hearAck = {
    nondet a = replies.filter(r => r.kind == "ACK_DELETE").oneOf()
    all { replies' = replies.exclude(Set(a)), frames' = frames,
      ackQ' = ackQ.exclude(Set(a.at)), opened' = opened, read' = read, misses' = misses,
      seen' = seen, got' = got,
      keepClock, keepMailbox, keepSender }
  }

  /// The contact runs its own client. It deposits the true blob in either
  /// replica, or tries another one, with a fresh or a spent token, and declares
  /// a `slot_day`. A fresh token on a slot never written always brings the true
  /// blob: junk there would only spoil its own message.
  action contactDeposits(claims: Set[int]): bool = {
    nondet s = outbox.keys().oneOf()
    nondet m = MAILBOXES.oneOf()
    nondet blob = Set(JUNK, outbox.get(s).blob).oneOf()
    nondet day = claims.union(Set(s._1)).oneOf()
    val r = (s._1, s._2, m)
    val old = spent.filter(k => k._1 == day and k._2 == m).map(k => k._3)
    val fresh = if (r.in(wrote.keys()) or blob != JUNK) Set(1000 + s._2) else Set()
    nondet token = old.union(fresh).oneOf()
    all { frames' = frames.union(Set({ kind: "DEPOSIT", who: "contact", at: r, day: day,
        blob: blob, token: token, sent: now, late: false })),
      uploads' = if (blob != JUNK) uploads.union(Set((r, blob))) else uploads,
      outbox' = outbox, depQ' = depQ, nonces' = nonces, e2e' = e2e,
      replies' = replies, keepClock, keepMailbox, keepRecipient }
  }
  action contact = contactDeposits(Set())
  /// The outsider saw a `slot_id` and must invent the preimages.
  action outsider = {
    nondet s = outbox.keys().oneOf()
    nondet m = MAILBOXES.oneOf()
    nondet kind = Set("DEPOSIT", "ACK_DELETE").oneOf()
    all { frames' = frames.union(Set({ kind: kind, who: "outsider", at: (s._1, s._2, m),
        day: s._1, blob: JUNK, token: 2000, sent: now, late: false })),
      replies' = replies, keepClock, keepMailbox, keepSender, keepRecipient }
  }

  /// Steps are repeated to make them likelier: frames move more than clocks.
  action traffic = any { encrypt, deposit, deposit, serve, serve, serve, serve, hearDeposit,
    fetch, fetch, hearFetch, hearFetch, ack, ack, hearAck, hearE2E }
  /// Everything.
  action step = any { traffic, traffic, traffic, traffic, traffic, traffic, tick, sleep,
    environment, crash, save, contact, outsider }
  /// Nobody attacks, nothing breaks: reaches long scenarios.
  action calm = any { traffic, traffic, traffic, traffic, traffic, traffic, tick }
  /// Calm, plus outages.
  action outages = any { calm, calm, calm, calm, calm, environment }
  /// Calm, plus long silences.
  action quiet = any { calm, calm, calm, calm, calm, calm, sleep }
  /// One message sent, read and sent again, with silences between.
  action resending = any { encrypt, deposit, hearDeposit, serve, serve, fetch, hearFetch, sleep }
  /// The sender alone, with outages: fills the window quickly.
  action sending = any { encrypt, encrypt, deposit, deposit, serve, serve, hearDeposit,
    hearDeposit, tick, environment }
  /// An outage loses every DEPOSIT, except to these replicas (n, mailbox).
  action onlyThrough(some: Set[(int, int)]): bool = any { encrypt, encrypt, serve, serve, hearDeposit,
    depositTo(depQ.filter(r => (r._2, r._3).in(some))) }
  /// Slot 0 reaches mailbox 0 only: a hole, if that one lies.
  action oneHole = any { onlyThrough(Set((0, 0), (1, 0), (1, 1), (4, 0), (4, 1))), tick }
  /// The same, while the recipient reads, also days later.
  action holeRead = any { onlyThrough(Set((0, 0), (1, 0), (1, 1))), fetch, fetch, serve,
    hearFetch, hearFetch, sleep }
  /// Slot 0 as above, and slots 1 to 3 reach no mailbox.
  action holesInARow = any { onlyThrough(Set((0, 0), (4, 0), (4, 1))), tick }
  /// The contact is the only one to deposit, each replica when it likes.
  action hostile = any { encrypt, contact, serve, serve, fetch, hearFetch, ack, tick }
  /// The same contact, declaring today as the `slot_day` of any slot.
  action forging = any { calm, calm, quiet, contactDeposits(Set(dayOf(now))) }

  // --- Properties --------------------------------------------------------
  def honest(r: Replica): bool = not((r._2, r._3).in(LIARS))
  val today = dayOf(now)
  val slots = outbox.keys()

  /// SW-061, M04: a replica is deleted only if its very blob was opened.
  val deletedOnlyIfOpened = cells.keys().forall(r =>
    (cells.get(r).gone != 0 and r.in(wrote.keys())) implies wrote.get(r).blobs.subseteq(opened))
  /// SW-052: one blob per slot in every upload, one blob per ratchet step.
  val oneBlobPerSlot = uploads.forall(a => uploads.forall(b =>
    ((a._1._1 == b._1._1 and a._1._2 == b._1._2) or a._2.step == b._2.step) implies a._2 == b._2))
  /// 7.3, 8.1: a slot is written once, only with the sender's blob, and never
  /// revived after deletion or expiry (8.3).
  val writtenOnce = wrote.keys().forall(r => and {
    wrote.get(r).times == 1,
    wrote.get(r).blobs.forall(b => (r, b).in(uploads)),
  })
  /// 8.1, SW-090: a token pays for one slot, a slot costs one token.
  val tokenSpentOnce = and {
    wrote.keys().forall(r => spent.filter(k => k._1 == r._1 and k._2 == r._3
      and k._3.in(Set(2 * r._2, 2 * r._2 + 1, 1000 + r._2))).size() <= 1),
    wrote.keys().forall(a => wrote.keys().forall(b => (a != b and a._1 == b._1 and a._3 == b._3)
      implies wrote.get(a).tokens.intersect(wrote.get(b).tokens) == Set())),
  }
  /// SW-065: repeating a DEPOSIT that was written is always OK, in any later state,
  /// after midnight too, until the blob expires.
  val retryIsOk = frames.forall(f => (f.kind == "DEPOSIT" and f.who != "outsider"
      and f.day == f.at._1 and live(f.at) and f.at.in(wrote.keys())
      and f.blob.in(wrote.get(f.at).blobs)) implies decide(f) == "OK")
  /// SW-061, SW-062, M11, M16: neither FETCH nor a DEPOSIT of another blob tells
  /// that an ACK came today; from midnight both show the deletion. It covers a blob
  /// written after the ACK: it would outlive midnight and date the ACK.
  def hourHidden(r: Replica): bool = live(r) implies {
    val probe = { kind: "DEPOSIT", who: "contact", at: r, day: r._1, blob: JUNK, token: 3000,
      sent: now, late: false }
    val gone = ackDay.get(r).day < today
    and { fetchAnswer(r) == (if (gone) "MISS" else "OK"),
      decide(probe) == (if (gone) "OK" else "REFUSED") }
  }
  val withdrawalHourHidden = ackDay.keys().forall(r => r.in(wrote.keys()) implies hourHidden(r))
  /// 8.3: ACK_DELETE stores nothing for a slot never written.
  val emptyAckStoresNothing = cells.keys().subseteq(wrote.keys())
  /// SW-077: each msg_id reaches the user at most once...
  val deliveredAtMostOnce = got.keys().forall(m => got.get(m) <= 1)
  /// ...and a blob that was opened did reach the user.
  val openedIsDelivered = opened.forall(b => got.get(b.msg) >= 1)
  /// SW-051, SW-088: the sender gives up on a replica only when its mailbox has
  /// answered or the day after `slot_day` is over: one OK does not end both.
  val bothReplicasDeposited = outbox.keys().forall(s => dayOpen(s._1) implies
    MAILBOXES.forall(m => (s._1, s._2, m).in(depQ.union(answered))))
  /// SW-061: after a blob is opened, both replicas get an ACK_DELETE, repeated
  /// until it arrives or the blob expires, also across a crash.
  val bothReplicasAcked = read.forall(s => MAILBOXES.forall(m => {
    val r = (s._1, s._2, m)
    live(r) implies r.in(ackQ.union(ackDay.keys())) }))
  /// SW-083, bounded liveness, first half: reading alone, with no more help
  /// from the sender, the recipient gets to every blob an honest replica holds.
  def reachesAll(d: int): bool = {
    val held = used(d).filter(n => MAILBOXES.exists(m => {
      val r = (d, n, m) honest(r) and fetchAnswer(r) == "OK" }))
    val stop = firstMissing(held.union(readOf(d)))
    held.exclude(readOf(d)).forall(n => expected(d) <= n and n <= stop + LOOK_AHEAD)
  }
  val lookAheadReachesAll = slots.forall(s => reachesAll(s._1))
  /// SW-023, bounded liveness, second half: what an honest mailbox confirmed is
  /// read or still there, until expiry.
  val confirmedIsReadable = slots.forall(s => outbox.get(s).ok.forall(m => {
    val r = (s._1, s._2, m)
    (honest(r) and live(r)) implies (s.in(read) or fetchAnswer(r) == "OK") }))
  /// SW-023, SW-054: against the true day of the slot, whatever a DEPOSIT declares.
  val writtenInItsDays = wrote.keys().forall(r =>
    wrote.get(r).on >= r._1 - 1 and wrote.get(r).on <= r._1 + 1)
  /// SW-089: one OK per slot lets the sender go on.
  val oneReplicaSuffices = slots.map(s => s._1).forall(d =>
    used(d).forall(n => outbox.get((d, n)).ok != Set()) implies windowOpen(d))
  def heldOn(d: int): Set[int] = used(d).filter(n => MAILBOXES.exists(m => {
    val r = (d, n, m) honest(r) and fetchAnswer(r) == "OK" }))
  /// SW-089: what the recipient ends up reading of day d if it goes on alone, with
  /// every mailbox up and the day over. In the worst order: the next counter first,
  /// the three after it only once it is empty. A replica becomes empty only if every
  /// answer its mailbox may choose says so to the client.
  def readInTheEnd(d: int): Set[int] = {
    val held = heldOn(d)
    0.to(3 * MAX_N).fold({ ns: readOf(d), ms: missesOf(d) }, (a, _) =>
      if (finished(a.ns, a.ms)) a else {
        val n = nextOf(a.ns, a.ms)
        val near = if (MAILBOXES.forall(m => (n, m).in(a.ms))) ahead4(n) else Set(n)
        { ns: a.ns.union(near.intersect(held)),
          ms: a.ms.union(tuples(near.exclude(held).exclude(a.ns), MAILBOXES).filter(r =>
            answersOf((d, r._1, r._2)).forall(x => isEmpty(x.ans, x.blob)))) }
      }).ns
  }
  /// Nothing can still fill a hole of day d.
  def settled(d: int): bool = and {
    not(depQ.exists(r => r._1 == d and dayOpen(d))),
    not(frames.exists(f => f.kind == "DEPOSIT" and f.at._1 == d)),
  }
  /// Below a blob, four counters in a row that no honest mailbox holds and nobody
  /// read (L14).
  def fourHoles(d: int): bool = heldOn(d).exists(h => 0.to(MAX_N).exists(n =>
    n + LOOK_AHEAD < h and ahead4(n).intersect(heldOn(d).union(readOf(d))) == Set()))
  val holesArePassed = slots.map(s => s._1).forall(d =>
    (settled(d) and not(fourHoles(d))) implies heldOn(d).subseteq(readInTheEnd(d)))
  /// SW-077: a message that a mailbox confirmed is not sent again before day 12, so
  /// a recipient who is away does not fill the flow with copies.
  val copiesWait = slots.forall(s => not(outbox.get(s).hasty))
  /// SW-023: nothing of a slot, blob or mark, outlives the start of day D+15.
  val expiredIsGone = cells.keys().forall(r => live(r))
  /// SW-023: no DEPOSIT of an honest sender is outside the days when it leaves.
  val acceptedWhenSent = frames.forall(f =>
    (f.who == "sender" and f.sent == now) implies accepts(f.day, now))

  val all_properties = and { deletedOnlyIfOpened, oneBlobPerSlot, writtenOnce, tokenSpentOnce,
    retryIsOk, withdrawalHourHidden, emptyAckStoresNothing, deliveredAtMostOnce,
    openedIsDelivered, bothReplicasDeposited, bothReplicasAcked, lookAheadReachesAll,
    confirmedIsReadable, expiredIsGone, acceptedWhenSent, writtenInItsDays, oneReplicaSuffices,
    holesArePassed, copiesWait }
  /// For Apalache, which the rounds of holesArePassed would stop for hours.
  val verified_properties = and { copiesWait,
    deletedOnlyIfOpened, oneBlobPerSlot, writtenOnce, tokenSpentOnce,
    retryIsOk, withdrawalHourHidden, emptyAckStoresNothing, deliveredAtMostOnce,
    openedIsDelivered, bothReplicasDeposited, bothReplicasAcked, lookAheadReachesAll,
    confirmedIsReadable, expiredIsGone, acceptedWhenSent, writtenInItsDays,
    oneReplicaSuffices }

  // --- Wider version that fails (see the `limit` line of the plan) --------
  /// holesArePassed also with four holes in a row (L14).
  val noBlobOutOfReach = slots.map(s => s._1).forall(d =>
    settled(d) implies heldOn(d).subseteq(readInTheEnd(d)))

  // --- Witnesses: each is false when its scenario happens -----------------
  val W_AllDelivered = got.keys().exists(m => got.get(m) == 0)
  val W_DeliveredDespiteLiar = read.forall(s => not(LIARS.exists(l => l._1 == s._2)))
  val W_LookAheadRead = read.forall(s => 0.to(MAX_N).forall(n => n < s._2 implies (s._1, n).in(read)))
  val W_WindowStalls = slots.forall(s => windowOpen(s._1))
  val W_DeleteTakesEffect = cells.keys().forall(r => not(cells.get(r).deleted))
  val W_LateDepositAfterDelete = frames.forall(f => not(f.kind == "DEPOSIT" and f.who == "contact"
    and f.at.in(cells.keys()) and cells.get(f.at).deleted))
  /// SW-065: a retry of a written blob lands after the last day of SW-023.
  val W_RetryAfterLastDay = frames.forall(f => not(f.kind == "DEPOSIT" and f.who == "sender"
    and f.at.in(cells.keys()) and not(accepts(f.day, now))))
  val W_RetryAcrossMidnight = frames.forall(f => not(f.kind == "DEPOSIT" and f.who == "sender"
    and f.sent % DAY == 0 and f.at._1 < dayOf(f.sent) and f.at.in(wrote.keys())))
  val W_FetchWhilePending = replies.forall(a => not(a.kind == "FETCH" and a.ans == "OK"
    and a.at.in(ackDay.keys())))
  val W_ProbeWhilePending = frames.forall(f => not(f.who == "contact" and f.blob == JUNK
    and f.at.in(ackDay.keys()) and ackDay.get(f.at).day == today))
  val W_MissThenWritten = replies.forall(a => not(a.kind == "FETCH" and a.ans == "MISS"
    and fetchAnswer(a.at) == "OK"))
  val W_AckOnEmptySlot = ackDay.keys().forall(r => ackDay.get(r).hit)
  /// The contact brings the replica it withheld after the ACK found it empty.
  val W_WithheldReplica = frames.forall(f => not(f.who == "contact" and f.blob != JUNK
    and f.at.in(ackDay.keys()) and not(f.at.in(wrote.keys()))))
  val W_FalseDay = frames.forall(f => f.day == f.at._1)
  val W_DayFinished = slots.forall(s =>
    expected(s._1) >= MAX_N or not(finished(readOf(s._1), missesOf(s._1))))
  /// The copy of a message that had an OK (SW-077).
  val W_LateCopy = slots.forall(s => slots.forall(o => not(outbox.get(s).msg == outbox.get(o).msg
    and s._1 >= o._1 + COPY_AFTER and outbox.get(o).ok != Set())))
  val W_HolePassed = slots.forall(s => 0.to(MAX_N).forall(n =>
    (n < expected(s._1)) implies (s._1, n).in(read)))
  val W_SpentTokenOnFreeSlot = frames.forall(f => not(f.who == "contact"
    and f.token < 1000 and not(f.at.in(wrote.keys())) and accepts(f.at._1, now)))
  val W_DepositAfterExpiry = frames.forall(f => not(f.who == "contact" and f.at.in(wrote.keys())
    and not(live(f.at))))
  val W_ResentAndBothOpened = opened.forall(a => opened.forall(b => a.msg == b.msg implies a == b))
  val W_OneRefusedOneOk = replies.forall(a => not(a.kind == "DEPOSIT" and a.ans == "REFUSED"
    and (a.at._1, a.at._2).in(slots) and outbox.get((a.at._1, a.at._2)).ok != Set()))
  val W_NextDayDeposit = wrote.keys().forall(r => r._1 <= today)
  val W_ReadOnLastDay = replies.forall(a =>
    not(a.kind == "FETCH" and a.ans == "OK" and a.at._1 + BLOB_DAYS - 1 == today))
}

/// Two messages, honest mailboxes, every action.
module slot_lifecycle_honest {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, SKEW = 240, LIARS = Set(),
    MUTANT = "none").*
}
/// One message in one slot of the day, and copies of it on later days.
module slot_lifecycle_one {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, SKEW = 240, LIARS = Set(),
    MUTANT = "none").*
}
/// Five slots: enough to leave the window of 3.
module slot_lifecycle_window {
  import slot_lifecycle(MSGS = 5, MAX_N = 5, SKEW = 240, LIARS = Set(),
    MUTANT = "none").*
}
/// As above, and one replica of slot 0 lies.
module slot_lifecycle_liar {
  import slot_lifecycle(MSGS = 5, MAX_N = 5, SKEW = 240, LIARS = Set((0, 0)),
    MUTANT = "none").*
}
/// Two slots, the first with a lying replica: small enough to read past the hole.
module slot_lifecycle_hole {
  import slot_lifecycle(MSGS = 2, MAX_N = 2, SKEW = 240, LIARS = Set((0, 0)),
    MUTANT = "none").*
}
/// One message, for Apalache: fewer actions, so that the same depth goes
/// further. It starts at 23:58 of `slot_day + 2`, when an ACK may leave, with the blob
/// unread in mailbox 0 and two late DEPOSITs of the contact in flight, one per mailbox: six
/// steps are enough to open it and see it deleted at midnight.
module slot_lifecycle_small {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, SKEW = 240, LIARS = Set(),
    MUTANT = "none") as S
  action init = {
    val b = { msg: 0, step: 0, nonce: 0 }
    val r = (1, 0, 0)
    val other = (1, 0, 1)
    def repeat(at) = { kind: "DEPOSIT", who: "contact", at: at, day: 1, blob: b, token: 0,
      sent: 4 * S::DAY - 120, late: false }
    all {
      S::now' = 4 * S::DAY - 120, S::health' = S::MAILBOXES.mapBy(_ => "up"),
      S::cells' = Map(r -> { deleted: false, blob: b, gone: 0, day: 1 }),
      S::spent' = Set(), S::frames' = Set(repeat(r), repeat(other)), S::replies' = Set(),
      S::outbox' = Map((1, 0) -> { msg: 0, blob: b, ok: Set(0), saved: true, hasty: false }),
      S::depQ' = Set(), S::nonces' = 1,
      S::opened' = Set(), S::read' = Set(), S::misses' = Set(),
      S::seen' = Map(), S::ackQ' = Set(), S::e2e' = Set(),
      S::got' = Map(0 -> 0),
      S::wrote' = Map(r -> { blobs: Set(b), times: 1, tokens: Set(0), by: "sender", on: 1 }),
      S::uploads' = Set((r, b), (other, b)), S::ackDay' = Map(), S::answered' = Set(r),
    }
  }
  action step = any { S::serve, S::fetch, S::hearFetch, S::ack, S::tick }
  val small_properties = S::verified_properties
  val W_deleted = not(S::cells.keys().exists(r => S::cells.get(r).deleted))
}
