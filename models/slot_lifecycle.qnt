// -*- mode: Bluespec; -*-
//
// The life of a message across its two mailbox replicas (RFC 0001, sections
// 5.2, 7.3, 8.1-8.3, 9.3, 10 and 14). No Rust exists yet: this checks the text.
//
// MODELLED. One flow. The sender's durable outbox and its window of 3, the two
// replicas of every slot, tokens, the 8.1 table, deletion at midnight, markers,
// expiry; the recipient's look-ahead of 3, its ACK queue and its memory of
// `msg_id`. Requests and replies are frames in flight: they may never arrive,
// arrive late (up to 1,200 s) or be repeated in a new frame. Mailboxes may be
// down, full, or lie. The sender may crash. A contact who holds the
// `WriteCap` probes the slot; an outsider knows only the `slot_id`.
//
// LEFT OUT. Fragments, RESEED, dummy flows, the invitation, SW-013 routing,
// the 32 slots a day of SW-086, timings of the Poisson processes, a restart of
// a mailbox, a `slot_day` field that disagrees with the `slot_id`.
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
  type Cell = { deleted: bool, blob: Blob, gone: int }
  type Frame = { kind: str, who: str, at: Replica, blob: Blob, token: int, sent: int }
  type Reply = { kind: str, at: Replica, ans: str, blob: Blob, sent: int }
  type Entry = { msg: int, blob: Blob, ok: Set[int], saved: bool }
  type Wrote = { blobs: Set[Blob], times: int, tokens: Set[int] }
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
  var nonces: int                     // fresh randomness
  var opened: Set[Blob]               // recipient's disk, from here down
  var read: Set[Slot]
  var seen: int -> int                // msg_id -> day it was opened
  var ackQ: Set[Replica]
  var e2e: Set[int]                   // msg_ids whose E2E confirmation came back
  // Ghosts: history no participant holds.
  var got: int -> int                 // times each msg_id was shown to the user
  var wrote: Replica -> Wrote
  var uploads: Set[(Slot, Blob)]
  var ackDay: Replica -> { day: int, hit: bool }  // first ACK; hit = it found a blob

  // --- Mailbox rules -----------------------------------------------------
  def accepts(d: int, t: int): bool = or {
    d == dayOf(t), d == dayOf(t) - 1,
    d == dayOf(t) + 1 and t % DAY >= DAY - DAY_TOLERANCE and MUTANT != "no_day_tolerance",
  }
  /// The table of 8.1: "WRITE" is the only outcome with an effect.
  def decide(f: Frame): str = {
    val isFree = not(f.at.in(cells.keys()))
    val isSpent = (f.at._1, f.at._3, f.token).in(spent) and MUTANT != "no_spent_check"
    val isFull = health.get(f.at._3) == "full"
    if (f.who == "outsider" and MUTANT != "no_cap_check") "REFUSED"
    else if (not(accepts(f.at._1, now))) "REFUSED"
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
    val life = if (MUTANT == "expires_early") BLOB_DAYS - 1 else BLOB_DAYS
    def due(c) = c.gone != 0 and c.gone <= dayOf(t)
    cells.keys().filter(r => r._1 + life > dayOf(t)
        and not(MUTANT == "no_marker" and due(cells.get(r))))
      .mapBy(r => { val c = cells.get(r)
        if (due(c)) { deleted: true, blob: NO_BLOB, gone: c.gone } else c })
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
  /// SW-053, section 14: a slot can be written until 12 h after its day ends.
  def rootAlive(d: int): bool = now < (d + 1) * DAY + ROOT_GRACE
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
    outbox' = Map(), nonces' = 0,
    opened' = Set(), read' = Set(), seen' = Map(), ackQ' = Set(), e2e' = Set(),
    got' = 0.to(MSGS - 1).mapBy(_ => 0),
    wrote' = Map(), uploads' = Set(), ackDay' = Map(),
  }

  action keepClock = all { now' = now, health' = health }
  action keepMailbox = all { cells' = cells, spent' = spent, wrote' = wrote, ackDay' = ackDay }
  action keepSender = all { outbox' = outbox, nonces' = nonces, uploads' = uploads, e2e' = e2e }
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
    wrote' = wrote, ackDay' = ackDay, keepSender,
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
      nonces' = nonces + 1, uploads' = uploads, e2e' = e2e,
      frames' = frames, replies' = replies, keepClock, keepMailbox, keepRecipient,
    }
  }
  /// Only the mutant "saves_after_sending" ever needs this second step.
  action save = {
    nondet s = outbox.keys().oneOf()
    all { not(outbox.get(s).saved),
      outbox' = outbox.setBy(s, e => e.with("saved", true)),
      nonces' = nonces, uploads' = uploads, e2e' = e2e,
      frames' = frames, replies' = replies, keepClock, keepMailbox, keepRecipient }
  }
  /// First DEPOSIT or a retry: same blob, new frame. The RFC does not say
  /// whether a retry carries the same token, so both are explored.
  action deposit = {
    nondet s = outbox.keys().oneOf()
    nondet m = MAILBOXES.oneOf()
    nondet k = Set(0, 1).oneOf()
    val e = outbox.get(s)
    all {
      not(m.in(e.ok)), rootAlive(s._1),
      frames' = frames.union(Set({ kind: "DEPOSIT", who: "sender", at: (s._1, s._2, m),
        blob: e.blob, token: 2 * s._2 + k, sent: now })),
      uploads' = uploads.union(Set((s, e.blob))),
      outbox' = outbox, nonces' = nonces, e2e' = e2e,
      replies' = replies, keepClock, keepMailbox, keepRecipient,
    }
  }
  /// Restart from disk. Reply keys lived in memory: replies in flight are lost.
  action crash = all {
    outbox' = outbox.keys().filter(s => outbox.get(s).saved).mapBy(s => outbox.get(s)),
    nonces' = nonces, uploads' = uploads, e2e' = e2e,
    frames' = frames, replies' = replies.filter(r => r.kind != "DEPOSIT"),
    keepClock, keepMailbox, keepRecipient,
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
      cells' = if (writes) cells.put(r, { deleted: false, blob: f.blob, gone: 0 })
        else if (acks and hit and cells.get(r).gone == 0)
          cells.set(r, if (MUTANT == "deletes_at_once")
              { deleted: true, blob: NO_BLOB, gone: dayOf(now) }
            else { ...cells.get(r), gone: dayOf(now) + 1 })
        else if (acks and not(known) and MUTANT == "marks_empty_slot")
          cells.put(r, { deleted: true, blob: NO_BLOB, gone: dayOf(now) })
        else cells,
      // The mutant charges a token for every OK, not only for a write.
      spent' = if (writes or (MUTANT == "retry_pays" and f.kind == "DEPOSIT" and answer == "OK"))
        spent.union(Set((r._1, r._3, f.token))) else spent,
      wrote' = if (writes) {
          val w = if (r.in(wrote.keys())) wrote.get(r) else { blobs: Set(), times: 0, tokens: Set() }
          wrote.put(r, { blobs: w.blobs.union(Set(f.blob)), times: w.times + 1,
            tokens: w.tokens.union(Set(f.token)) })
        } else wrote,
      ackDay' = if (acks and not(r.in(ackDay.keys())))
        ackDay.put(r, { day: dayOf(now), hit: hit }) else ackDay,
      keepClock, keepSender, keepRecipient,
    }
  }

  /// The sender learns the outcome. REFUSED changes nothing: the RFC gives no
  /// rule for it, so the sender just tries again.
  action hearDeposit = {
    nondet a = replies.filter(r => r.kind == "DEPOSIT").oneOf()
    val s = (a.at._1, a.at._2)
    all {
      replies' = replies.exclude(Set(a)), frames' = frames,
      outbox' = if (a.ans == "OK" and s.in(outbox.keys()))
        outbox.setBy(s, e => { ...e, ok: e.ok.union(Set(a.at._3)) }) else outbox,
      nonces' = nonces, uploads' = uploads, e2e' = e2e,
      keepClock, keepMailbox, keepRecipient,
    }
  }
  /// The recipient's confirmation (9.3) comes back through the other flow.
  action hearE2E = {
    nondet m = got.keys().filter(k => got.get(k) > 0 and not(k.in(e2e))).oneOf()
    all { e2e' = e2e.union(Set(m)), outbox' = outbox, nonces' = nonces, uploads' = uploads,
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
        blob: NO_BLOB, token: 0, sent: now })),
      replies' = replies, keepClock, keepMailbox, keepSender, keepRecipient,
    }
  }
  /// Open, deliver, move on and queue both ACKs in one transaction. The RFC
  /// does not ask for this; the mutant "opens_then_stores" shows why it must.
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
      ackQ' = if (opens or MUTANT == "acks_after_miss") ackQ.union(both) else ackQ,
      seen' = if (isNew) seen.put(a.blob.msg, dayOf(now)) else seen,
      got' = if (isNew) got.setBy(a.blob.msg, c => c + 1) else got,
      keepClock, keepMailbox, keepSender,
    }
  }
  action ack = {
    nondet r = ackQ.oneOf()
    all { frames' = frames.union(Set({ kind: "ACK_DELETE", who: "recipient", at: r,
        blob: NO_BLOB, token: 0, sent: now })),
      replies' = replies, keepClock, keepMailbox, keepSender, keepRecipient }
  }
  action hearAck = {
    nondet a = replies.filter(r => r.kind == "ACK_DELETE").oneOf()
    all { replies' = replies.exclude(Set(a)), frames' = frames,
      ackQ' = ackQ.exclude(Set(a.at)), opened' = opened, read' = read, seen' = seen, got' = got,
      keepClock, keepMailbox, keepSender }
  }

  /// The contact holds the `WriteCap`: it repeats the true blob or tries another
  /// one, with a spent token or, where the slot was once written, a fresh one.
  action contact = {
    nondet s = outbox.keys().oneOf()
    nondet m = MAILBOXES.oneOf()
    nondet blob = Set(JUNK, outbox.get(s).blob).oneOf()
    val r = (s._1, s._2, m)
    val old = spent.filter(k => k._1 == s._1 and k._2 == m).map(k => k._3)
    nondet token = (if (r.in(wrote.keys())) old.union(Set(1000 + s._2)) else old).oneOf()
    all { frames' = frames.union(Set({ kind: "DEPOSIT", who: "contact", at: r,
        blob: blob, token: token, sent: now })),
      replies' = replies, keepClock, keepMailbox, keepSender, keepRecipient }
  }
  /// The outsider saw a `slot_id` and must invent the preimages.
  action outsider = {
    nondet s = outbox.keys().oneOf()
    nondet m = MAILBOXES.oneOf()
    nondet kind = Set("DEPOSIT", "ACK_DELETE").oneOf()
    all { frames' = frames.union(Set({ kind: kind, who: "outsider", at: (s._1, s._2, m),
        blob: JUNK, token: 2000, sent: now })),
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

  // --- Properties --------------------------------------------------------
  def live(r: Replica): bool = r._1 + BLOB_DAYS > dayOf(now)
  def honest(r: Replica): bool = not((r._2, r._3).in(LIARS))
  val today = dayOf(now)
  val slots = outbox.keys()

  /// SW-061, M04: a replica is deleted only if its very blob was opened.
  val deletedOnlyIfOpened = cells.keys().forall(r =>
    (cells.get(r).gone != 0 and r.in(wrote.keys())) implies wrote.get(r).blobs.subseteq(opened))
  /// SW-052: one blob per slot in every upload, one blob per ratchet step.
  val oneBlobPerSlot = uploads.forall(a => uploads.forall(b =>
    (a._1 == b._1 or a._2.step == b._2.step) implies a._2 == b._2))
  /// 7.3, 8.1: a slot is written once, only with the sender's blob, and never
  /// revived after deletion or expiry (8.3).
  val writtenOnce = wrote.keys().forall(r => and {
    wrote.get(r).times == 1,
    wrote.get(r).blobs.forall(b => ((r._1, r._2), b).in(uploads)),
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
      and accepts(f.at._1, now) and f.at.in(wrote.keys())
      and f.blob.in(wrote.get(f.at).blobs)) implies decide(f) == "OK")
  /// SW-062, M11: neither FETCH nor a DEPOSIT of another blob tells the contact
  /// that an ACK came today; from midnight both show the deletion.
  def hourHidden(r: Replica): bool = live(r) implies {
    val probe = { kind: "DEPOSIT", who: "contact", at: r, blob: JUNK, token: 3000, sent: now }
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
  /// Section 14: at most 3 past the first slot not confirmed.
  val senderWindow = slots.map(s => s._1).forall(d =>
    used(d).forall(n => n <= firstMissing(used(d).filter(k => confirmed(outbox.get((d, k)))))
      + LOOK_AHEAD))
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
  /// SW-023: no DEPOSIT of an honest sender is refused because of its day.
  val honestDayAccepted = frames.forall(f => f.who == "sender" implies accepts(f.at._1, now))

  val all_properties = and { deletedOnlyIfOpened, oneBlobPerSlot, writtenOnce, tokenSpentOnce,
    retryIsOk, withdrawalHourHidden, emptyAckStoresNothing, deliveredAtMostOnce,
    openedIsDelivered, senderWindow, lookAheadReachesAll, confirmedIsReadable,
    honestDayAccepted }

  // --- Wider versions that fail (see the `limit` lines of the plan) -------
  /// withdrawalHourHidden without "the ACK found a blob".
  val hourHiddenInAnyOrder = ackDay.keys().forall(r => r.in(wrote.keys()) implies hourHidden(r))
  /// The two replicas disappear on the same day.
  val replicasVanishTogether = ackDay.keys().forall(a => ackDay.keys().forall(b =>
    (a._1 == b._1 and a._2 == b._2 and ackDay.get(a).hit and ackDay.get(b).hit)
      implies ackDay.get(a).day == ackDay.get(b).day))
  /// lookAheadReachesAll when a replica lies, looking only at days the sender can
  /// no longer write, so that no retry can still fill the hole.
  val noBlobOutOfReach = slots.forall(s => reachesAll(s._1) or rootAlive(s._1)
    or frames.exists(f => f.kind == "DEPOSIT" and f.at._1 == s._1))
  /// Section 14, "the other replica suffices": one OK per slot lets the sender go on.
  val oneReplicaSuffices = slots.map(s => s._1).forall(d =>
    used(d).forall(n => outbox.get((d, n)).ok != Set()) implies windowOpen(d))
  /// Every deposited replica is freed once the message is read and acknowledged.
  val readIsFreed = cells.keys().forall(r => and {
    (r._1, r._2).in(read), not(r.in(ackQ)), not(cells.get(r).deleted),
    not(frames.exists(f => f.kind == "ACK_DELETE" and f.at == r)),
  } implies cells.get(r).gone != 0)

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
  val W_BlobOutOfReach = noBlobOutOfReach
  val W_SpentTokenOnFreeSlot = frames.forall(f => not(f.who == "contact"
    and not(f.at.in(wrote.keys())) and accepts(f.at._1, now)))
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
/// Six messages: enough slots to leave the window of 3.
module slot_lifecycle_window {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, CONFIRM = "any", SKEW = 120, LIARS = Set(),
    MUTANT = "none").*
}
/// As above, and one replica of slot 0 lies; one OK confirms a slot.
module slot_lifecycle_liar {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, CONFIRM = "any", SKEW = 120, LIARS = Set((0, 0)),
    MUTANT = "none").*
}
/// The same liar; both OKs are needed to confirm a slot.
module slot_lifecycle_both {
  import slot_lifecycle(MSGS = 6, MAX_N = 6, CONFIRM = "both", SKEW = 120, LIARS = Set((0, 0)),
    MUTANT = "none").*
}
/// Client 120 s ahead and mailbox 120 s behind: 240 s apart, both within SW-028.
module slot_lifecycle_skew {
  import slot_lifecycle(MSGS = 2, MAX_N = 3, CONFIRM = "any", SKEW = 240, LIARS = Set(),
    MUTANT = "none").*
}
