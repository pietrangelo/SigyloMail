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
// READINGS CHOSEN where the text leaves a choice:
// - 8.1 does not say whether a full mailbox answers OK to a blob it already
//   holds. Here it does; the other reading is the mutant "full_before_slot".
// - A slot that waits for midnight is not yet "deleted" for 8.1: otherwise see
//   the mutant "pending_as_deleted".
// - The mailbox trusts the `slot_day` of a DEPOSIT, which 7.3 does not bind to
//   the `slot_id`, and ignores that of an ACK_DELETE.
// - SW-088, "wiped at its first OK or REFUSED", holds for every request, not
//   only for those of a closed contact.
//
// LEFT OUT. Fragments, RESEED, dummy flows, the invitation, SW-013 routing, the
// 32 slots a day of SW-086, a restart of a mailbox, a restore from backup, the
// closing of a contact. Held mail (SW-143): it is acknowledged like any other,
// so `got` counts what is handed over, held or shown. The delays of SW-061 and
// SW-088 are "at any later time", which includes the real ones.
//
// CANNOT SHOW. Nothing about cryptography (a capability is held or not, a blob
// opens or not), nor about statistical anonymity. Exploration is bounded.
// Liveness is checked as safety: a message still owed is still readable.
module slot_lifecycle {
  /// Distinct messages the sender wants to deliver, one fragment each.
  const MSGS: int
  /// Slots of one day the model may use (the RFC allows 32).
  const MAX_N: int
  /// Meaning of "not confirmed by a mailbox" (section 14, "gap in the sequence
  /// of slots"): "any" = one OK confirms the slot, "both" = both are needed.
  const CONFIRM: str
  /// How far the sender's clock may run ahead of a mailbox's, in seconds.
  const SKEW: int
  /// Replicas (n, mailbox) that take a DEPOSIT, say OK, and always answer MISS.
  const LIARS: Set[(int, int)]
  /// "none", or a bug from slot_lifecycle_mutants.qnt.
  const MUTANT: str

  // --- RFC constants, in seconds and days --------------------------------
  pure val DAY = 86400
  pure val DAY_TOLERANCE = 120        // SW-023
  pure val ROOT_GRACE = 43200         // SW-053: R[D] erased at D+1, 12:00
  pure val BLOB_DAYS = 15             // SW-023
  pure val LOOK_AHEAD = 3             // SW-083 and section 14
  pure val MAX_TRANSIT = 1200         // section 5.1
  pure val MAILBOXES = Set(0, 1)
  /// Instants of a day where a rule changes: 00:00, 12:00, 23:56, 23:58. Each
  /// stands for the interval up to the next one.
  pure def nextInstant(t: int): int = {
    val tod = t % DAY
    t - tod + (if (tod < ROOT_GRACE) ROOT_GRACE
      else if (tod < DAY - 2 * DAY_TOLERANCE) DAY - 2 * DAY_TOLERANCE
      else if (tod < DAY - DAY_TOLERANCE) DAY - DAY_TOLERANCE else DAY)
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
    sent: int }
  type Reply = { kind: str, at: Replica, ans: str, blob: Blob, sent: int }
  type Entry = { msg: int, blob: Blob, ok: Set[int], saved: bool }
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
  def accepts(d: int, t: int): bool = or {
    d == dayOf(t), d == dayOf(t) - 1,
    d == dayOf(t) + 1 and t % DAY >= DAY - DAY_TOLERANCE and MUTANT != "no_day_tolerance",
  }
  /// The table of 8.1: "WRITE" is the only outcome with an effect.
  def decide(f: Frame): str = {
    val isFree = not(f.at.in(cells.keys()))
    val isSpent = (f.day, f.at._3, f.token).in(spent) and MUTANT != "no_spent_check"
    val isFull = health.get(f.at._3) == "full"
    if (f.who == "outsider" and MUTANT != "no_cap_check") "REFUSED"
    else if (not(accepts(f.day, now))) "REFUSED"
    else if (MUTANT == "token_before_slot" and isSpent) "REFUSED"
    else if (MUTANT == "full_before_slot" and isFull) "REFUSED"
    else if (isFree) { if (isSpent or isFull) "REFUSED" else "WRITE" }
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
  def confirmed(e: Entry): bool =
    if (CONFIRM == "any") e.ok != Set() else e.ok == MAILBOXES
  def windowOpen(d: int): bool = {
    val f = firstMissing(used(d).filter(n => confirmed(outbox.get((d, n)))))
    used(d).size() <= f + LOOK_AHEAD + (if (MUTANT == "window_of_4") 1 else 0)
  }
  /// SW-053, section 14: a slot is first written at most 12 h after its day; a
  /// DEPOSIT already sent is repeated until the end of the day after (SW-088).
  def rootAlive(d: int): bool = now < (d + 1) * DAY + ROOT_GRACE
  def dayOpen(d: int): bool = now < (d + 2) * DAY
  def readOf(d: int): Set[int] = read.filter(s => s._1 == d).map(s => s._2)
  /// SW-083, "the next expected counter": the first one not read yet, so that a
  /// hole is tried again. The mutant reads it as "one past the last read".
  def expected(d: int): int =
    if (MUTANT == "skips_holes") readOf(d).fold(0, (a, n) => if (n >= a) n + 1 else a)
    else firstMissing(readOf(d))

  // --- Actions -----------------------------------------------------------
  action init = all {
    now' = DAY,
    health' = MAILBOXES.mapBy(_ => "up"),
    cells' = Map(), spent' = Set(), frames' = Set(), replies' = Set(),
    outbox' = Map(), depQ' = Set(), nonces' = 0,
    opened' = Set(), read' = Set(), seen' = Map(), ackQ' = Set(), e2e' = Set(),
    got' = 0.to(MSGS - 1).mapBy(_ => 0),
    wrote' = Map(), uploads' = Set(), ackDay' = Map(), answered' = Set(),
  }

  action keepClock = all { now' = now, health' = health }
  action keepMailbox = all { cells' = cells, spent' = spent, wrote' = wrote, ackDay' = ackDay,
    answered' = answered }
  action keepSender = all { outbox' = outbox, depQ' = depQ, nonces' = nonces, uploads' = uploads, e2e' = e2e }
  action keepRecipient = all {
    opened' = opened, read' = read, seen' = seen, ackQ' = ackQ, got' = got }

  /// Time moves to an instant t. Frames that would travel too long are lost.
  action moveTo(t: int): bool = all {
    now' = t, health' = health,
    cells' = sweep(t),
    spent' = spent.filter(k =>
      k._1 + (if (MUTANT == "spent_forgotten_early") 0 else 1) >= dayOf(t)),
    frames' = frames.filter(f => t <= nextInstant(f.sent) + MAX_TRANSIT),
    replies' = replies.filter(f => t <= nextInstant(f.sent) + MAX_TRANSIT),
    seen' = if (MUTANT == "forgets_msg_id")
        seen.keys().filter(m => seen.get(m) + BLOB_DAYS > dayOf(t)).mapBy(m => seen.get(m))
      else seen,
    opened' = opened, read' = read, ackQ' = ackQ, got' = got,
    wrote' = wrote, ackDay' = ackDay, answered' = answered, keepSender,
  }
  action tick = moveTo(nextInstant(now))
  /// Everyone is quiet for days: to the edge of a blob's life.
  action sleep = {
    nondet days = Set(13, 14, 15).oneOf()
    all { dayOf(now) <= 2, moveTo((dayOf(now) + days) * DAY) }
  }
  action environment = {
    nondet m = MAILBOXES.oneOf()
    nondet h = Set("up", "down", "full").oneOf()
    all { now' = now, health' = health.set(m, h), frames' = frames, replies' = replies,
      keepMailbox, keepSender, keepRecipient }
  }

  /// SW-052: blob and ratchet reach the disk in one transaction. A message not
  /// confirmed E2E may take a new slot once its old one is closed (section 14);
  /// the ratchet step is the size of the outbox, as each encryption makes one.
  action encrypt = {
    nondet ahead = Set(0, SKEW).oneOf()
    nondet m = 0.to(MSGS - 1).oneOf()
    val d = dayOf(now + ahead)
    val n = used(d).size()
    val old = outbox.keys().filter(s => outbox.get(s).msg == m)
    val blob = { msg: m, step: outbox.keys().size(), nonce: nonces }
    all {
      n < MAX_N, windowOpen(d),
      // New messages go out in order; an old one goes out again at most once.
      0.to(MSGS - 1).forall(k => k < m implies outbox.keys().exists(s => outbox.get(s).msg == k)),
      old.size() < 2, not(m.in(e2e)), old.forall(s => not(rootAlive(s._1))),
      outbox' = outbox.put((d, n),
        { msg: m, blob: blob, ok: Set(), saved: MUTANT != "saves_after_sending" }),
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
  /// First DEPOSIT or a retry: same blob, new frame. The RFC does not say
  /// whether a retry carries the same token, so both are explored.
  action deposit = {
    nondet r = depQ.oneOf()
    nondet k = Set(0, 1).oneOf()
    val e = outbox.get((r._1, r._2))
    all {
      rootAlive(r._1) or ((r, e.blob).in(uploads) and dayOpen(r._1)),
      frames' = frames.union(Set({ kind: "DEPOSIT", who: "sender", at: r, day: r._1,
        blob: e.blob, token: 2 * r._2 + k, sent: now })),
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
      opened' = opened, read' = read, seen' = seen, got' = got, keepClock, keepMailbox,
    }
  }

  /// A mailbox handles one request (8.1, 8.2, 8.3) and answers.
  action serve = {
    nondet f = frames.oneOf()
    val r = f.at
    val answer = if (f.kind == "DEPOSIT") decide(f)
      else if (f.kind == "FETCH") { if ((r._2, r._3).in(LIARS)) "MISS" else fetchAnswer(r) }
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
          blob: if (f.kind == "FETCH" and answer == "OK") cells.get(r).blob else NO_BLOB,
          sent: now }))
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
    val n = expected(d) + k
    all {
      d + BLOB_DAYS > dayOf(now), n < MAX_N, not((d, n).in(read)),
      frames' = frames.union(Set({ kind: "FETCH", who: "recipient", at: (d, n, m),
        day: d, blob: NO_BLOB, token: 0, sent: now })),
      replies' = replies, keepClock, keepMailbox, keepSender, keepRecipient,
    }
  }
  /// Open, deliver, move on and queue both ACKs in one transaction (SW-061).
  action hearFetch = {
    nondet a = replies.filter(r => r.kind == "FETCH").oneOf()
    nondet crashes = Set(false, true).oneOf()
    val s = (a.at._1, a.at._2)
    val opens = a.ans == "OK" and a.blob.msg >= 0 and not(a.blob.in(opened))
    val both = MAILBOXES.map(m => (s._1, s._2, m))
    val isNew = opens and not(a.blob.msg.in(seen.keys()) and MUTANT != "no_msg_id_check")
      and not(crashes and MUTANT == "opens_then_stores")
    all {
      replies' = replies.exclude(Set(a)), frames' = frames,
      opened' = if (opens) opened.union(Set(a.blob)) else opened,
      read' = if (opens) read.union(Set(s)) else read,
      ackQ' = if (opens or MUTANT == "acks_after_miss") ackQ.union(
          if (MUTANT == "acks_one_replica") Set(a.at) else both) else ackQ,
      seen' = if (isNew) seen.put(a.blob.msg, dayOf(now)) else seen,
      got' = if (isNew) got.setBy(a.blob.msg, c => c + 1) else got,
      keepClock, keepMailbox, keepSender,
    }
  }
  action ack = {
    nondet r = ackQ.oneOf()
    all { live(r), frames' = frames.union(Set({ kind: "ACK_DELETE", who: "recipient", at: r,
        day: r._1, blob: NO_BLOB, token: 0, sent: now })),
      replies' = replies, keepClock, keepMailbox, keepSender, keepRecipient }
  }
  action hearAck = {
    nondet a = replies.filter(r => r.kind == "ACK_DELETE").oneOf()
    all { replies' = replies.exclude(Set(a)), frames' = frames,
      ackQ' = ackQ.exclude(Set(a.at)), opened' = opened, read' = read, seen' = seen, got' = got,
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
        blob: blob, token: token, sent: now })),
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
        day: s._1, blob: JUNK, token: 2000, sent: now })),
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
  /// The sender alone, with outages: fills the window quickly.
  action sending = any { encrypt, encrypt, deposit, deposit, serve, serve, hearDeposit,
    hearDeposit, tick, environment }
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
  /// 8.1: repeating a DEPOSIT that was written is always OK, in any later state.
  val retryIsOk = frames.forall(f => (f.kind == "DEPOSIT" and f.who != "outsider"
      and accepts(f.day, now) and f.at.in(wrote.keys())
      and f.blob.in(wrote.get(f.at).blobs)) implies decide(f) == "OK")
  /// SW-062, M11: neither FETCH nor a DEPOSIT of another blob tells the contact
  /// that an ACK came today; from midnight both show the deletion.
  def hourHidden(r: Replica): bool = live(r) implies {
    val probe = { kind: "DEPOSIT", who: "contact", at: r, day: r._1, blob: JUNK, token: 3000, sent: now }
    val gone = ackDay.get(r).day < today
    and { fetchAnswer(r) == (if (gone) "MISS" else "OK"),
      accepts(r._1, now) implies decide(probe) == (if (gone) "OK" else "REFUSED") }
  }
  val withdrawalHourHidden = ackDay.keys().forall(r => ackDay.get(r).hit implies hourHidden(r))
  /// 8.3: ACK_DELETE stores nothing for a slot never written.
  val emptyAckStoresNothing = cells.keys().subseteq(wrote.keys())
  /// Section 14, 9.3: each msg_id reaches the user at most once...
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
  /// SW-023: nothing of a slot, blob or mark, outlives the start of day D+15.
  val expiredIsGone = cells.keys().forall(r => live(r))
  /// SW-023: no DEPOSIT of an honest sender is outside the days when it leaves.
  val acceptedWhenSent = frames.forall(f =>
    (f.who == "sender" and f.sent == now) implies accepts(f.day, now))

  val all_properties = and { deletedOnlyIfOpened, oneBlobPerSlot, writtenOnce, tokenSpentOnce,
    retryIsOk, withdrawalHourHidden, emptyAckStoresNothing, deliveredAtMostOnce,
    openedIsDelivered, bothReplicasDeposited, bothReplicasAcked, lookAheadReachesAll,
    confirmedIsReadable, expiredIsGone, acceptedWhenSent }

  // --- Wider versions that fail (see the `limit` lines of the plan) -------
  /// withdrawalHourHidden also when the ACK came, on the same day, before the
  /// blob: then the blob outlives midnight, and its writer knows when it wrote.
  def hourHiddenFrom(writer: str): bool = ackDay.keys().forall(r =>
    (r.in(wrote.keys()) and not(ackDay.get(r).hit) and wrote.get(r).by == writer
      and wrote.get(r).on == ackDay.get(r).day) implies hourHidden(r))
  val hourHiddenFromContact = hourHiddenFrom("contact")
  val hourHiddenFromSender = hourHiddenFrom("sender")
  /// SW-023 against the true day of the slot, whatever the DEPOSIT declares.
  val writtenInItsDays = wrote.keys().forall(r =>
    wrote.get(r).on >= r._1 - 1 and wrote.get(r).on <= r._1 + 1)
  /// retryIsOk also for a frame that crosses the last accepted midnight.
  val retryIsOkAnyDay = frames.forall(f => (f.kind == "DEPOSIT" and f.who == "sender"
    and f.at.in(wrote.keys()) and f.blob.in(wrote.get(f.at).blobs)) implies decide(f) == "OK")
  /// lookAheadReachesAll when a replica lies, once the sender owes no DEPOSIT, so that no retry can still fill the hole.
  val noBlobOutOfReach = slots.forall(s => reachesAll(s._1)
    or depQ.exists(r => r._1 == s._1 and dayOpen(s._1))
    or frames.exists(f => f.kind == "DEPOSIT" and f.at._1 == s._1))
  /// Section 14, "the other replica suffices": one OK per slot lets the sender go on.
  val oneReplicaSuffices = slots.map(s => s._1).forall(d =>
    used(d).forall(n => outbox.get((d, n)).ok != Set()) implies windowOpen(d))
  // --- Witnesses: each is false when its scenario happens -----------------
  val W_AllDelivered = got.keys().exists(m => got.get(m) == 0)
  val W_DeliveredDespiteLiar = read.forall(s => not(LIARS.exists(l => l._1 == s._2)))
  val W_LookAheadRead = read.forall(s => 0.to(MAX_N).forall(n => n < s._2 implies (s._1, n).in(read)))
  val W_WindowStalls = slots.forall(s => windowOpen(s._1))
  val W_DeleteTakesEffect = cells.keys().forall(r => not(cells.get(r).deleted))
  val W_LateDepositAfterDelete = frames.forall(f => not(f.kind == "DEPOSIT" and f.who == "sender"
    and f.at.in(cells.keys()) and cells.get(f.at).deleted and accepts(f.at._1, now)))
  val W_RetryAcrossMidnight = frames.forall(f => not(f.kind == "DEPOSIT" and f.who == "sender"
    and f.sent % DAY == 0 and f.at._1 < dayOf(f.sent) and f.at.in(wrote.keys())))
  val W_FetchWhilePending = replies.forall(a => not(a.kind == "FETCH" and a.ans == "OK"
    and a.at.in(ackDay.keys())))
  val W_ProbeWhilePending = frames.forall(f => not(f.who == "contact" and f.blob == JUNK
    and f.at.in(ackDay.keys()) and ackDay.get(f.at).day == today))
  val W_MissThenWritten = replies.forall(a => not(a.kind == "FETCH" and a.ans == "MISS"
    and fetchAnswer(a.at) == "OK"))
  val W_AckBeforeDeposit = ackDay.keys().forall(r => ackDay.get(r).hit or not(r.in(wrote.keys())))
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
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "none").*
}
/// One message in one slot of the day, and copies of it on later days.
module slot_lifecycle_one {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "none").*
}
/// Five slots: enough to leave the window of 3.
module slot_lifecycle_window {
  import slot_lifecycle(MSGS = 5, MAX_N = 5, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "none").*
}
/// As above, and one replica of slot 0 lies; one OK confirms a slot.
module slot_lifecycle_liar {
  import slot_lifecycle(MSGS = 5, MAX_N = 5, CONFIRM = "any", SKEW = 120, LIARS = Set((0, 0)),
    MUTANT = "none").*
}
/// The same liar; both OKs are needed to confirm a slot.
module slot_lifecycle_both {
  import slot_lifecycle(MSGS = 5, MAX_N = 5, CONFIRM = "both", SKEW = 120, LIARS = Set((0, 0)),
    MUTANT = "none").*
}
/// Client 120 s ahead and mailbox 120 s behind: 240 s apart, both within SW-028.
module slot_lifecycle_skew {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 240, LIARS = Set(),
    MUTANT = "none").*
}
/// One message, for Apalache: fewer actions, so that the same depth goes
/// further. It starts at 23:58, with the blob in mailbox 0 and still owed to
/// mailbox 1: six steps are enough to open it and see it deleted at midnight.
module slot_lifecycle_small {
  import slot_lifecycle(MSGS = 1, MAX_N = 1, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "none") as S
  action init = {
    val b = { msg: 0, step: 0, nonce: 0 }
    val r = (1, 0, 0)
    all {
      S::now' = 2 * S::DAY - S::DAY_TOLERANCE, S::health' = S::MAILBOXES.mapBy(_ => "up"),
      S::cells' = Map(r -> { deleted: false, blob: b, gone: 0, day: 1 }),
      S::spent' = Set((1, 0, 0)), S::frames' = Set(), S::replies' = Set(),
      S::outbox' = Map((1, 0) -> { msg: 0, blob: b, ok: Set(0), saved: true }),
      S::depQ' = Set((1, 0, 1)), S::nonces' = 1,
      S::opened' = Set(), S::read' = Set(), S::seen' = Map(), S::ackQ' = Set(), S::e2e' = Set(),
      S::got' = Map(0 -> 0),
      S::wrote' = Map(r -> { blobs: Set(b), times: 1, tokens: Set(0), by: "sender", on: 1 }),
      S::uploads' = Set((r, b)), S::ackDay' = Map(), S::answered' = Set(r),
    }
  }
  action step = any { S::deposit, S::serve, S::fetch, S::hearFetch, S::ack, S::tick }
  val small_properties = S::all_properties
  val W_deletedInBoth = not(S::cells.keys().size() == 2
    and S::cells.keys().forall(r => S::cells.get(r).deleted))
}
