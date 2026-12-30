// -*- mode: Bluespec; -*-
//
// The states of an invitation and of the contact it creates: RFC 0001 section
// 7.2 (SW-050, SW-130 to SW-148), SW-061, SW-088, sections 14 and 15, traps D15
// to D18. No code exists yet: the model checks the text.
//
// Alice invites, Bruno replies, Mallory knows `inv`: Mallory reads, writes and
// deletes in the slots of the two invitation flows, copies Bruno's reply and
// replies too. In every slot there are two replicas. Alice and Bruno crash
// between any two steps and keep what the text says is saved. Any response can
// be lost, any mailbox can be full, days pass and clients stay away.
//
// Simplifications. Cryptography is an oracle: a handshake message is a number,
// which stands for its bytes, its digest, its transcript and its safety code.
// A crash in the middle of a transaction is a mutant, not a behaviour. The
// clients poll slots in any order, and an empty read or a hidden blob changes
// nothing, so neither is a step. A request reaches the mailbox at once, but its
// response can be lost; only for the block can the request be lost too (SW-088).
// Rereading a closed day more than once is allowed: the content cannot change by
// then. When Bruno's slot belongs to a closed day he
// goes on from today, not through every counter in between. The delays of SW-061
// and SW-088 are any delay, and Bruno reads inv/A in any order, which includes
// that of SW-147.
//
// Left out: the first confirmation (SW-078), clock skew, the warning of SW-131, content held by a pending
// contact, backups (SW-135), a replaced invitation, encodings and lengths.
// The model proves nothing about cryptography or anonymity, assumes users who
// really compare the codes, and its exploration is bounded.
module invitation {
  // --- Parameters ------------------------------------------------------
  /// "remote" or "inPerson" (SW-139).
  const MODE: str
  /// Days from issue to expiry, at most 29 (SW-130).
  const LIFE: int
  /// What Mallory has beyond `inv`: "photo" (both codes and the X25519 keys),
  /// "card" (Alice scans a card of Mallory's).
  const EXTRA: Set[str]
  /// Under `fair`: faults, longest absence, replicas whose mailbox hides blobs.
  const FAULTS: int
  const AWAY: int
  const HIDES: Set[int]
  /// Start when a reply waits in its slot: the later steps, for Apalache.
  const LATE: bool
  /// "none", or an injected bug: see invitation_mutants.qnt.
  const MUTANT: str

  pure val ISSUE = 100
  pure val EXPIRY = ISSUE + LIFE
  pure val D0 = EXPIRY - 30
  /// SW-023: a blob expires at the start of day slot_day + 15.
  pure val BLOB_DAYS = 15
  /// SW-144.
  pure val PENDING_DAYS = 15
  /// SW-145: n from 0 to 3.
  pure val N_MAX = 3
  pure val REPS = Set(1, 2)

  // Messages. Bruno's handshakes are 10 * card + run, always below 100.
  pure val BLOCK = 1
  pure val MARKER = 2
  /// Opens with `inv`, but is no valid message.
  pure val JUNK = 3
  /// Mallory's handshakes: own keys; Bruno's keys, computed by breaking
  /// X25519, without `conf` (D18) and with it (the limit of L10).
  pure val OWN = 100
  pure val SAME_KEYS = 101
  pure val PHOTOGRAPHED = 102
  pure def isBrunos(m: int): bool = m >= 10 and m < 100

  // --- State -----------------------------------------------------------
  type Slot = { flow: str, day: int, n: int, rep: int }
  /// `by` stands for the blob: the same message sealed by another is another
  /// blob. `ackDay`: day of the ACK_DELETE, 0 if none. `gone`: only the mark.
  type Blob = { msg: int, by: str, ackDay: int, gone: bool }
  /// `state`: none, pending, confirmed, closed. `d0` stands for the roots.
  type Session = { id: int, d0: int, state: str }
  /// `phase`: open, accepted, cancelled, expired. `owed`: deposits of the block
  /// sent without a response. `known` (slots opened) and `placed` (replicas
  /// handled today) are lost in a crash. Ghosts: `scanned`, all the cards;
  /// `cards`, how many when she accepted.
  type Alice = { phase: str, since: int, card: int, digest: int, session: Session,
                 known: Set[Slot], toAck: Set[Slot], owed: Set[Slot], placed: Set[int],
                 scanned: Set[int], cards: int, sessions: int, notices: int }
  /// `id`: the saved reply, 0 if none; (`day`, `n`): its slot; `oks`: replicas
  /// that said OK there. `hand`: he has the block, saved with its ACK_DELETE
  /// (SW-061). `stopped`: replicas refused after the expiry day. Only `known` is
  /// lost in a crash. Ghost `begun`: the day on which he chose the slot.
  type Bruno = { card: int, hand: bool, known: Set[Slot], toAck: Set[Slot],
                 id: int, day: int, n: int, oks: Set[int], session: Session,
                 runs: int, sessions: int, notices: int, everOk: bool,
                 begun: int, stopped: Set[int], gaveUp: bool }
  type State = {
    day: int, slots: Slot -> Blob, a: Alice, b: Bruno,
    // First day on which each is back; only `fair` uses it.
    back: str -> int,
    // Ghosts. `content`: user content that left, by side and session.
    compared: Set[str], content: Set[{ side: str, id: int }], flooded: bool,
    replyWritten: bool, faults: int, event: str,
  }
  var s: State

  pure val noSession = { id: 0, d0: 0, state: "none" }
  pure def live(x: Session): bool = x.state == "pending" or x.state == "confirmed"
  pure def newSession(id: int, slotDay: int): Session = {
    id: id, d0: if (MUTANT == "rootsFromSlot") slotDay else D0,
    state: if (MODE == "inPerson") "confirmed" else "pending" }

  // --- Mailbox (section 8) ----------------------------------------------
  pure def dayOpen(d: int, today: int): bool = d == today or d == today - 1
  /// DEPOSIT: the slot first, then the day and the space (SW-065).
  pure def refuses(st: State, k: Slot, msg: int, by: str, full: bool): bool =
    if (st.slots.keys().contains(k)) {
      val old = st.slots.get(k)
      not(old.gone) and (old.msg != msg or old.by != by)
    } else full or not(dayOpen(k.day, st.day))
  pure def deposited(st: State, k: Slot, msg: int, by: str, full: bool): State =
    if (refuses(st, k, msg, by, full) or st.slots.keys().contains(k)) st
    else { ...st, slots: st.slots.put(k, { msg: msg, by: by, ackDay: 0, gone: false }),
           replyWritten: st.replyWritten or (k.flow == "B" and by == "bruno") }
  /// ACK_DELETE: effective at midnight, nothing saved for an empty slot.
  pure def ack(st: State, k: Slot): State =
    if (not(st.slots.keys().contains(k)) or st.slots.get(k).ackDay != 0) st
    else { ...st, slots: st.slots.setBy(k, x => { ...x, ackDay: st.day }) }
  /// SW-061: not before the start of slot_day + 2, when no mailbox writes the slot
  /// any more. The delay of 1 to 24 hours is any delay.
  pure def ackable(st: State, ks: Set[Slot]): Set[Slot] =
    ks.filter(k => st.day >= k.day + 2 or MUTANT == "acksAtOnce")
  pure def readable(st: State, flow: str): Set[Slot] =
    st.slots.keys().filter(k => k.flow == flow and not(st.slots.get(k).gone))
  pure def bothReplicas(k: Slot): Set[Slot] = REPS.map(r => { ...k, rep: r })

  // --- Alice, the inviter -----------------------------------------------
  /// SW-131, SW-147: the block until acceptance, the marker from the day after.
  pure def canPlaceA(st: State, r: int): bool = and {
    st.day <= EXPIRY, not(st.a.placed.contains(r)),
    st.a.phase == "open" or (st.a.phase != "expired" and st.day > st.a.since) }
  pure def slotA(d: int, r: int): Slot = { flow: "A", day: d, n: 0, rep: r }
  pure def placedA(st: State, r: int, full: bool): State = {
    val msg = if (st.a.phase == "open" or MUTANT == "blockForever") BLOCK else MARKER
    { ...deposited(st, slotA(st.day, r), msg, "alice", full),
      a: { ...st.a, placed: st.a.placed.union(Set(r)) }, event: "placed" }
  }
  /// SW-088, SW-131: a deposit of the block is lost on the way. It is completed
  /// later, also after acceptance, in the same slot.
  pure def lostA(st: State, r: int): State = { ...st, event: "block lost",
    a: { ...st.a, placed: st.a.placed.union(Set(r)), owed: st.a.owed.union(Set(slotA(st.day, r))) } }
  pure def completedA(st: State, k: Slot): State = {
    ...deposited(st, k, BLOCK, "alice", false), event: "block completed",
    a: { ...st.a, owed: st.a.owed.exclude(Set(k)) } }

  /// SW-141: a valid card is scanned.
  pure def scannedCard(st: State, card: int): State = {
    val a = { ...st.a, scanned: st.a.scanned.union(Set(card)) }
    if (a.phase == "accepted" and MUTANT == "cardCancelsAccepted")
      { ...st, a: { ...a, phase: "cancelled" }, event: "cancelled" }
    else if (a.phase != "open" or a.card == card) { ...st, a: a, event: "card ignored" }
    else if (a.card == 0 or MUTANT == "lastCardWins") { ...st, a: { ...a, card: card },
      event: "card" }
    else { ...st, a: { ...a, phase: "cancelled", since: st.day }, event: "cancelled" }
  }

  /// Does the message match the card and complete the handshake (SW-141)?
  pure def fits(m: int, card: int): bool =
    if (isBrunos(m)) m / 10 == card
    else if (m == OWN) card == OWN
    else if (m == SAME_KEYS) card > 0 and card < 10 and MUTANT == "cardWithoutConf"
    else m == PHOTOGRAPHED and card > 0 and card < 10
  pure def valid(m: int, card: int): bool =
    if (MODE == "remote" or MUTANT == "cardIgnored") isBrunos(m) or m >= OWN else fits(m, card)

  /// SW-141, SW-146: which slots of inv/B she reads. After absence too.
  pure def toReadB(st: State): Set[Slot] = readable(st, "B").filter(k => and {
    not(st.a.known.contains(k)), k.day <= EXPIRY, st.a.phase != "expired",
    MODE == "inPerson" and st.a.phase == "open" implies (st.a.card != 0 or MUTANT == "readsBeforeScan"),
    MUTANT == "onlyToday" implies k.day == st.day,
    MUTANT == "onlyFirstSlot" implies k.n == 0 })
  /// She opens a blob. Acceptance is one transaction (SW-138), and saves the
  /// ACK_DELETE of both replicas, sent later (SW-061).
  pure def readB(st: State, k: Slot): State = {
    val m = st.slots.get(k).msg
    val a = { ...st.a, known: st.a.known.union(Set(k)),
              toAck: st.a.toAck.union(bothReplicas(k)) }
    val noticed = { ...st, a: { ...a, notices: a.notices + 1 }, event: "notice" }
    if (a.phase == "open" and valid(m, a.card))
      { ...st, event: "accepted",
        a: { ...a, phase: if (MUTANT == "splitAcceptance") "open" else "accepted", since: st.day,
             digest: m, session: newSession(m, k.day), sessions: a.sessions + 1,
             cards: a.scanned.size() } }
    else if (a.phase == "open" and MUTANT == "invalidConsumes")
      { ...noticed, a: { ...noticed.a, phase: "expired" } }
    else if (a.phase == "cancelled" or (m == a.digest and MUTANT != "noDigest"))
      { ...st, a: a, event: "same reply" }
    else if (MUTANT == "silentAfterAcceptance" and a.phase == "accepted")
      { ...st, a: a, event: "silent" }
    else noticed
  }
  pure def ackedB(st: State, k: Slot): State = { ...ack(st, k), event: "ack",
    a: { ...st.a, toAck: st.a.toAck.exclude(Set(k)) } }
  /// SW-141: the card and the cancellation are saved. In the mutant a crash on
  /// the same day undoes them.
  pure def crashedA(st: State): State = {
    val undone = MUTANT == "cardNotSaved" and st.a.phase == "cancelled" and st.a.since == st.day
    { ...st, event: "crash A", a: { ...st.a, known: Set(), placed: Set(),
        phase: if (undone) "open" else st.a.phase, since: if (undone) 0 else st.a.since,
        card: if (MUTANT == "cardNotSaved") 0 else st.a.card } }
  }

  // --- Bruno, the replier -----------------------------------------------
  /// SW-130, SW-140: checks the invitation; in person he saves keys and card.
  pure def canStart(st: State): bool = st.b.card == 0 and st.day >= D0 and st.day <= EXPIRY
  pure def toReadA(st: State): Set[Slot] =
    if (st.b.card == 0 or st.b.hand or st.b.id != 0 or st.day > EXPIRY) Set()
    else readable(st, "A").filter(k => not(st.b.known.contains(k)))
  pure def readA(st: State, k: Slot): State = {
    val m = st.slots.get(k).msg
    { ...st, event: if (m == MARKER) "marker" else "read A",
      b: { ...st.b, hand: m == BLOCK, known: st.b.known.union(Set(k)),
           toAck: st.b.toAck.union(bothReplicas(k)),
           notices: st.b.notices + (if (m == MARKER) 1 else 0) } }
  }
  pure def ackedA(st: State, k: Slot): State = { ...ack(st, k), event: "ack",
    b: { ...st.b, toAck: st.b.toAck.exclude(Set(k)) } }

  /// The one handshake (SW-132), saved with session and blob (SW-052, SW-142).
  pure def canReply(st: State): bool = st.b.hand and st.b.id == 0 and st.day <= EXPIRY
  pure def replied(st: State): State = {
    val id = 10 * st.b.card + st.b.runs
    { ...st, event: "handshake", b: { ...st.b, runs: st.b.runs + 1, id: id, day: st.day, n: 0, begun: st.day,
      hand: false, session: newSession(id, st.day), sessions: st.b.sessions + 1 } }
  }
  /// Mutant sentBeforeSaved: the reply leaves, then a crash forgets it.
  pure def repliedUnsaved(st: State): State = {
    val sent = deposited(st, { flow: "B", day: st.day, n: 0, rep: 1 }, 10 * st.b.card + st.b.runs, "bruno", false)
    { ...sent, event: "crash B", b: { ...st.b, runs: st.b.runs + 1, hand: false, known: Set() } }
  }

  /// SW-145. After the expiry day he only completes the slot he has (SW-132).
  pure def canPlaceB(st: State, r: int): bool = and {
    st.b.id != 0, not(st.b.oks.contains(r)), not(st.b.stopped.contains(r)),
    st.b.day <= st.day,
    st.b.day <= EXPIRY + (if (MUTANT == "slotAfterExpiry") 1 else 0),
    st.day <= EXPIRY + 1, MUTANT == "oneOkIsEnough" implies st.b.oks == Set() }
  pure def placedB(st: State, r: int, full: bool, lost: bool): State = {
    val b = st.b
    val k = { flow: "B", day: b.day, n: b.n, rep: r }
    val after = deposited(st, k, b.id, "bruno", full)
    if (lost) { ...after, event: "response lost" }
    else if (not(refuses(st, k, b.id, "bruno", full)))
      { ...after, event: "reply OK", b: { ...b, oks: b.oks.union(Set(r)), everOk: true } }
    else if (MUTANT == "stopsAtRefused") { ...after, event: "reply REFUSED", b: { ...b, oks: REPS } }
    else if (st.day > EXPIRY and MUTANT != "slotAfterExpiry")
      { ...after, event: "reply REFUSED", b: { ...b, stopped: b.stopped.union(Set(r)) } }
    else {
      val open = dayOpen(b.day, st.day)
      val moved = { ...b, begun: st.day, oks: Set(), n: if (open and b.n < N_MAX) b.n + 1 else 0,
        day: if (not(open)) st.day else if (b.n < N_MAX) b.day else b.day + 1 }
      { ...after, event: "reply REFUSED",
        b: if (MUTANT == "newHandshakePerSlot")
             { ...moved, id: 10 * b.card + b.runs, runs: b.runs + 1,
               session: { ...b.session, id: 10 * b.card + b.runs } }
           else moved }
    }
  }
  /// SW-145: OK from both replicas, and the blob expires tomorrow. It looks at
  /// nothing but the deposits and the calendar.
  pure def canRepeat(st: State): bool = and { MUTANT != "neverRepeats", st.b.id != 0,
    st.b.oks == REPS, st.day >= st.b.day + BLOB_DAYS - 1, st.day <= EXPIRY }
  pure def crashedB(st: State): State = { ...st, event: "crash B",
    b: { ...st.b, known: Set(),
         card: if (MUTANT == "newCardAfterCrash" and st.b.id == 0 and st.b.card > 0)
           st.b.card + 1 else st.b.card } }

  // --- The contact (SW-134, SW-143, SW-144) -------------------------------
  pure def closed(x: Session): Session = { ...x, state: "closed" }
  /// The two users compare; `side` records the outcome on its own client.
  pure def canCompare(st: State, side: str): bool = and {
    MODE == "remote", live(st.a.session), live(st.b.session),
    (if (side == "A") st.a.session else st.b.session).state == "pending" }
  pure def comparedBy(st: State, side: str): State = {
    val same = or { st.a.session.id == st.b.session.id,
      // D15: Mallory replied with Bruno's own identity key.
      MUTANT == "codeOverIdentity" and st.a.session.id == SAME_KEYS }
    def after(x) = if (same) { ...x, state: "confirmed" } else closed(x)
    val both = MUTANT == "confirmsBothSides" and same
    { ...st, event: if (same) "codes equal" else "codes differ",
      compared: if (same) st.compared.union(Set(side)) else st.compared,
      a: if (side == "A" or both) { ...st.a, session: after(st.a.session) } else st.a,
      b: if (side == "A" and not(both)) st.b
         else if (not(same) and MUTANT == "closingForgets")
           { ...st.b, session: noSession, id: 0, oks: Set() }
         else { ...st.b, session: after(st.b.session) } }
  }
  pure def canWrite(x: Session): bool = x.state == "confirmed" or (MUTANT == "pendingWrites" and live(x))
  pure def wrote(st: State, side: str): State = { ...st, event: "content",
    content: st.content.union(Set({ side: side, id: if (side == "A") st.a.session.id else st.b.session.id })) }

  // --- Days --------------------------------------------------------------
  /// Midnights pass: deletions, expiry of blobs, and the clients' deadlines.
  pure def later(st: State, days: int): State = {
    val t = st.day + days
    def late(x) = x.state == "pending" and t > EXPIRY + PENDING_DAYS and MUTANT != "pendingForever"
    // SW-132: he keeps the session, for she may have accepted. The mutant closes
    // it if no deposit had an OK.
    val gaveUp = MUTANT == "closesUnanswered" and st.b.id != 0 and not(st.b.everOk)
      and t > EXPIRY + 1 and live(st.b.session)
    { ...st, day: t, event: "day",
      slots: st.slots.keys().filter(k => t < k.day + BLOB_DAYS).mapBy(k => {
        val x = st.slots.get(k)
        { ...x, gone: x.gone or x.ackDay != 0 } }),
      a: { ...st.a, placed: Set(), toAck: st.a.toAck.filter(k => t < k.day + BLOB_DAYS),
        owed: st.a.owed.filter(k => t <= k.day + 1),
        phase: if (st.a.phase == "open" and t > EXPIRY + 1) "expired" else st.a.phase,
        session: if (late(st.a.session)) closed(st.a.session) else st.a.session },
      b: { ...st.b, toAck: st.b.toAck.filter(k => t < k.day + BLOB_DAYS),
        gaveUp: st.b.gaveUp or gaveUp,
        session: if (gaveUp or late(st.b.session)) closed(st.b.session) else st.b.session } }
  }

  // --- Actions -------------------------------------------------------------
  pure val fresh: State = {
    day: ISSUE, slots: Map(), back: Map("A" -> 0, "B" -> 0),
    a: { phase: "open", since: 0, card: 0, digest: 0, session: noSession, known: Set(),
         toAck: Set(), owed: Set(), placed: Set(), scanned: Set(), cards: 0, sessions: 0,
         notices: 0 },
    b: { card: 0, hand: false, known: Set(), toAck: Set(), id: 0, day: 0, n: 0, oks: Set(),
         session: noSession, runs: 0, sessions: 0, notices: 0, everOk: false, begun: 0,
         stopped: Set(), gaveUp: false },
    compared: Set(), content: Set(), flooded: false, replyWritten: false, faults: 0, event: "init",
  }
  pure def scannedInvitation(st: State): State =
    { ...st, b: { ...st.b, card: 1 }, event: "scan" }
  /// Ten steps later: block deposited and read, card scanned, reply in both
  /// replicas, all on the expiry day.
  pure val waiting: State = {
    val block = placedA(placedA(scannedInvitation(later(fresh, LIFE)), 1, false), 2, false)
    val sent = replied(readA(block, slotA(EXPIRY, 1)))
    val carded = if (MODE == "inPerson") scannedCard(sent, 1) else sent
    placedB(placedB(carded, 1, false, false), 2, false, false)
  }
  action init = s' = if (LATE) waiting else fresh

  /// SW-140, SW-142: he can show the same card again; after acceptance another
  /// scan of it changes nothing.
  pure def cardShown(st: State): bool =
    MODE == "inPerson" and st.b.card != 0 and st.a.phase == "open" and st.a.card != st.b.card

  action scanCard = all { cardShown(s), s' = scannedCard(s, s.b.card) }
  action readReply = {
    val ks = toReadB(s).filter(k => not(HIDES.contains(k.rep)))
    all { ks != Set(), nondet k = oneOf(ks) s' = readB(s, k) }
  }
  action scanInvitation = all { canStart(s), s' = scannedInvitation(s) }
  action readBlock = {
    val ks = toReadA(s).filter(k => not(HIDES.contains(k.rep)))
    all { ks != Set(), nondet k = oneOf(ks) s' = readA(s, k) }
  }
  action reply = all { canReply(s), any {
    s' = replied(s),
    all { MUTANT == "sentBeforeSaved", s' = repliedUnsaved(s) } } }
  action repeat = all { canRepeat(s),
    s' = { ...s, b: { ...s.b, day: s.day, n: 0, begun: s.day, oks: Set() },
         event: "repeat" } }
  action compare(side: str): bool = all { canCompare(s, side), s' = comparedBy(s, side) }
  action write = any {
    all { canWrite(s.a.session), s' = wrote(s, "A") },
    all { canWrite(s.b.session), s' = wrote(s, "B") } }
  action acks = any {
    all { ackable(s, s.a.toAck) != Set(), nondet k = oneOf(ackable(s, s.a.toAck)) s' = ackedB(s, k) },
    all { ackable(s, s.b.toAck) != Set(), nondet k = oneOf(ackable(s, s.b.toAck)) s' = ackedA(s, k) } }
  action complete = all { s.a.owed != Set(), nondet k = oneOf(s.a.owed) s' = completedA(s, k) }
  action deposits(faulty: bool): bool = {
    nondet r = oneOf(REPS)
    nondet full = oneOf(if (faulty) Set(true, false) else Set(false))
    nondet lost = oneOf(if (faulty) Set(true, false) else Set(false))
    any { all { canPlaceA(s, r), s' = placedA(s, r, full) },
          all { faulty, s.a.phase == "open", canPlaceA(s, r), s' = lostA(s, r) },
          all { canPlaceB(s, r), s' = placedB(s, r, full, lost) } }
  }

  /// No interceptor; losses, full mailboxes, crashes and absences at will.
  action honest = any {
    deposits(true), complete, deposits(false), scanCard, readReply, scanInvitation, readBlock, reply,
    repeat, compare("A"), compare("B"), write, acks,
    s' = crashedA(s), s' = crashedB(s),
    all { s.day <= EXPIRY + PENDING_DAYS, nondet n = oneOf(Set(1, 1, 16)) s' = later(s, n) },
  }

  /// Mallory's messages: garbage, own handshakes, Bruno's reply once written.
  val forged = Set(JUNK, OWN, SAME_KEYS)
    .union(if (EXTRA.contains("photo")) Set(PHOTOGRAPHED) else Set())
    .union(if (s.replyWritten and s.b.id != 0) Set(s.b.id) else Set())
  /// All the reply slots of the day at once.
  pure def flood(st: State): State =
    { ...tuples(0.to(N_MAX), REPS).fold(st, (x, p) =>
        deposited(x, { flow: "B", day: st.day, n: p._1, rep: p._2 }, JUNK, "mallory", false)),
      flooded: true, event: "flood" }
  action mallory = any {
    nondet d = oneOf(Set(s.day - 1, s.day))
    nondet n = oneOf(0.to(N_MAX))
    nondet r = oneOf(REPS)
    nondet m = oneOf(forged)
    s' = { ...deposited(s, { flow: "B", day: d, n: n, rep: r }, m, "mallory", false), event: "forged reply" },
    nondet r = oneOf(REPS)
    nondet m = oneOf(Set(JUNK, MARKER))
    s' = { ...deposited(s, { flow: "A", day: s.day, n: 0, rep: r }, m, "mallory", false), event: "forged A" },
    all { s.slots.keys() != Set(), nondet k = oneOf(s.slots.keys())
          s' = { ...ack(s, k), event: "hostile ack" } },
    s' = flood(s),
    all { EXTRA.contains("card"), s.a.card != OWN, s' = scannedCard(s, OWN) },
  }
  action step = any { honest, honest, honest, mallory }

  /// Bounded liveness: whoever is present finishes the work of the day before
  /// midnight; at most FAULTS crashes, losses, refusals or absences.
  def here(who: str): bool = s.day >= s.back.get(who)
  val aliceBusy = or { REPS.exists(r => canPlaceA(s, r)), s.a.owed != Set(),
    cardShown(s) and here("B"),
    toReadB(s).exists(k => not(HIDES.contains(k.rep))), canCompare(s, "A") and here("B") }
  val brunoBusy = or { REPS.exists(r => canPlaceB(s, r)), canStart(s), canReply(s), canRepeat(s),
    toReadA(s).exists(k => not(HIDES.contains(k.rep))), canCompare(s, "B") and here("A") }
  /// `lucky`, drawn once a step, spreads the faults over the walk: drawn in each
  /// branch, it would spend them all before the reply exists. Faults are more
  /// likely while the reply is under way.
  action fault(lucky: bool, after: State): bool =
    all { lucky, s.faults < FAULTS, s' = { ...after, faults: s.faults + 1 } }
  action fair = {
    nondet luck = oneOf(1.to(6))
    val lucky = luck == 1 or (luck <= 3 and s.b.id != 0 and s.a.phase == "open")
    nondet r = oneOf(REPS)
    nondet full = oneOf(Set(true, false))
    nondet days = oneOf(Set(1, AWAY))
    any {
      all { here("A"), any {
        all { canPlaceA(s, r), any { s' = placedA(s, r, false), fault(lucky, placedA(s, r, true)) } },
        all { s.a.phase == "open", canPlaceA(s, r), fault(lucky, lostA(s, r)) },
        complete, readReply,
        all { here("B"), any { scanCard, compare("A"), compare("B") } },
        fault(lucky, crashedA(s)),
        fault(lucky, { ...s, back: s.back.set("A", s.day + days), event: "away A" }) } },
      all { here("B"), any {
        all { canPlaceB(s, r), any { s' = placedB(s, r, false, false), fault(lucky, placedB(s, r, full, not(full))) } },
        scanInvitation, readBlock, reply, repeat,
        fault(lucky, crashedB(s)),
        fault(lucky, { ...s, back: s.back.set("B", s.day + days), event: "away B" }) } },
      acks,
      all { not(here("A") and aliceBusy), not(here("B") and brunoBusy),
            s.day <= EXPIRY + PENDING_DAYS, s' = later(s, 1) },
    }
  }

  /// Like `fair`, with one of Mallory's moves: copies of Bruno's reply in other
  /// slots, garbage next to it, or all the reply slots of a day (as a fault).
  action meddle(m: int): bool = all {
    m == JUNK or s.replyWritten,
    not(s.slots.keys().exists(k => k.flow == "B" and k.day == s.day and s.slots.get(k).by == "mallory")),
    nondet n = oneOf(0.to(N_MAX))
    nondet r = oneOf(REPS)
    s' = { ...deposited(s, { flow: "B", day: s.day, n: n, rep: r }, m, "mallory", false), event: "meddle" } }
  action copies = any { fair, fair, meddle(s.b.id) }
  action jams = any { fair, fair, meddle(JUNK) }
  action floods = {
    nondet luck = oneOf(1.to(6))
    any { fair, all { luck == 1, s.faults < FAULTS, s' = { ...flood(s), faults: s.faults + 1 } } }
  }

  // --- Properties ------------------------------------------------------------
  /// SW-134, SW-143, D15: at a distance content leaves only for a session that
  /// this side's user has compared, and never for Mallory's.
  val P1_noContentBeforeComparison = MODE == "remote" implies s.content.forall(c =>
    s.compared.contains(c.side) and isBrunos(c.id))
  /// SW-133, SW-137, D17: equal codes, same session, same roots.
  val P2_sameCodeSameRoots = s.compared == Set("A", "B") implies and {
    s.a.session.id == s.b.session.id, s.a.session.d0 == s.b.session.d0 }
  /// SW-050, SW-132, SW-138.
  val P3_oneSessionPerSide = s.a.sessions <= 1 and s.b.sessions <= 1
  /// SW-132, SW-141, SW-148: only a valid reply, the calendar or a second card
  /// ends the invitation.
  val P4_invalidConsumesNothing = and {
    s.a.phase == "expired" implies s.day > EXPIRY + 1,
    s.a.phase == "cancelled" implies s.a.scanned.size() > 1,
    s.a.phase == "accepted" implies s.a.digest != JUNK }
  /// SW-141, D18: `inv` alone, and a quantum computer, is not enough: Alice must
  /// also have scanned Mallory's card.
  val P5_invIsNotEnough = MODE == "inPerson" and s.a.session.id != 0 implies
    isBrunos(s.a.session.id) or (s.a.session.id == OWN and s.a.scanned.contains(OWN))
  /// SW-141: with two different cards scanned before acceptance there is no
  /// session, also across a crash.
  val P5_twoCardsNoSession = s.a.cards <= 1
  /// SW-144.
  val P7_pendingEnds = s.day > EXPIRY + PENDING_DAYS implies
    s.a.session.state != "pending" and s.b.session.state != "pending"
  /// SW-131, SW-147: after acceptance or cancellation no new slot has the block.
  val P8_noBlockAfterAcceptance = s.a.since > 0 implies s.slots.keys().forall(k =>
    s.slots.get(k).by == "alice" and s.slots.get(k).msg == BLOCK implies k.day <= s.a.since)
  /// SW-146: a message opened and refused, or not the accepted one, is noticed.
  val P9_differentMessageNoticed = s.a.phase == "open" or s.a.phase == "accepted" implies
    s.a.known.forall(k => s.slots.keys().contains(k) and s.slots.get(k).msg != s.a.digest
      implies s.a.notices > 0)
  /// SW-132: no reply in a slot after the expiry day, and no slot begun after it.
  val P10_replySlotInTime = s.b.begun <= EXPIRY and s.slots.keys().forall(k =>
    s.slots.get(k).by == "bruno" implies k.day <= EXPIRY)
  /// SW-141, SW-148: nothing changes an accepted invitation, nor in person the
  /// contact.
  val P11_acceptanceStays = s.a.sessions > 0 implies and {
    s.a.phase == "accepted", s.a.session.id == s.a.digest,
    MODE == "inPerson" implies s.a.session.state == "confirmed" }
  /// SW-132, SW-144: he does not close a session that she has accepted.
  val P12_noOneSidedClosing = s.b.gaveUp implies s.a.session.id != s.b.id
  val all_properties = and { P1_noContentBeforeComparison, P2_sameCodeSameRoots,
    P3_oneSessionPerSide, P4_invalidConsumesNothing, P5_invIsNotEnough, P5_twoCardsNoSession,
    P7_pendingEnds, P8_noBlockAfterAcceptance, P9_differentMessageNoticed,
    P10_replySlotInTime, P11_acceptanceStays, P12_noOneSidedClosing }

  /// Only without an interceptor (steps `honest` and `fair`), SW-146, SW-147:
  /// no notice on either side and no cancellation.
  val P6_noFalseNotice = s.a.notices == 0 and s.b.notices == 0 and s.a.phase != "cancelled"
  /// Only under `fair`: every fault costs at most one absence.
  val P6_contactCompletes = s.day > ISSUE + FAULTS * AWAY implies and {
    s.a.session.state == "confirmed", s.b.session.state == "confirmed",
    s.a.session.id == s.b.session.id }

  // --- Witnesses: each must be violated -------------------------------------
  val done = s.a.session.id == s.b.session.id and s.a.session.state == "confirmed"
    and s.b.session.state == "confirmed"
  val W_codesDiffer = s.event != "codes differ"
  val W_oneSideConfirmed = not(s.compared.size() == 1 and s.content != Set())
  /// A copy of the reply on another day is the one accepted, then compared.
  val W_copyOnOtherDay = not(done and s.a.since > s.b.day and s.a.known.exists(k =>
    k.day != s.b.day and s.slots.keys().contains(k) and s.slots.get(k).by == "mallory"
    and s.slots.get(k).msg == s.a.digest))
  val W_acceptedAfterInvalid = not(s.event == "accepted" and s.a.notices > 0)
  val W_sameKeysRefused = not(s.event == "notice" and s.a.phase == "open" and
    s.a.known.exists(k => s.slots.keys().contains(k) and s.slots.get(k).msg == SAME_KEYS))
  val W_cancelled = s.event != "cancelled"
  val W_cardAfterAcceptance = not(s.event == "card ignored" and s.a.phase == "accepted" and s.a.scanned.size() > 1)
  val W_realReplyNoticed = not(s.event == "notice" and s.a.digest == OWN and s.b.sessions == 1)
  val W_markerThenBlock = not(s.b.notices > 0 and s.b.sessions == 1)
  val W_pendingClosed = not(s.a.session.state == "closed" and s.day > EXPIRY + PENDING_DAYS)
  /// The accepted reply is found again in another slot of the walk of SW-145.
  val W_sameReplyAgain = not(s.event == "same reply" and s.a.known.exists(k => k.n > 0))
  /// SW-145: refused at n = 0 to 3, then n = 0 of the next day.
  val W_nextDayAfterFour = not(s.flooded and s.event == "reply OK" and s.b.n == 0 and
    0.to(N_MAX).forall(n => REPS.exists(r => {
      val k = { flow: "B", day: s.b.day - 1, n: n, rep: r }
      s.slots.keys().contains(k) and s.slots.get(k).by == "mallory" })))
  /// Bruno is about to deposit in a deleted slot, which answers OK.
  val W_okAfterDeletion = not(REPS.exists(r => {
    val k = { flow: "B", day: s.b.day, n: s.b.n, rep: r }
    canPlaceB(s, r) and s.slots.keys().contains(k) and s.slots.get(k).gone }))
  val W_acceptedAfterExpiry = not(s.event == "accepted" and s.day == EXPIRY + 1)
  val W_doneDespiteFaults = not(done and s.faults == FAULTS)
  /// Bruno repeats a reply that Alice has already accepted (SW-145).
  val W_repeatAfterAcceptance = not(s.event == "repeat" and s.a.phase == "accepted")
  /// A block completed after acceptance, in a slot that was empty (SW-088).
  val W_blockCompletedLate = not(s.event == "block completed" and s.a.phase == "accepted")
  /// Declared limit, SW-132: a reply that a mailbox took in time, unread when
  /// the keys go, is lost.
  val L_replyInTimeIsRead = not(s.a.phase == "expired" and s.b.oks == REPS and s.b.day == EXPIRY)
}

module remote {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "none").*
}
module in_person {
  import invitation(MODE = "inPerson", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "none").*
}
module remote_liar {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(1), LATE = false, MUTANT = "none").*
}
/// The longest invitation, with an absence longer than the life of a blob.
module remote_long {
  import invitation(MODE = "remote", LIFE = 29, EXTRA = Set(),
    FAULTS = 1, AWAY = 16, HIDES = Set(), LATE = false, MUTANT = "none").*
}
module in_person_long {
  import invitation(MODE = "inPerson", LIFE = 29, EXTRA = Set(),
    FAULTS = 1, AWAY = 16, HIDES = Set(), LATE = false, MUTANT = "none").*
}
/// Alice may also scan a card of Mallory's.
module in_person_cards {
  import invitation(MODE = "inPerson", LIFE = 3, EXTRA = Set("card"),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "none").*
}
/// Mallory photographed both codes and breaks X25519 (L10).
module in_person_photo {
  import invitation(MODE = "inPerson", LIFE = 3, EXTRA = Set("photo"),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = false, MUTANT = "none").*
}
/// For Apalache.
module remote_late {
  import invitation(MODE = "remote", LIFE = 3, EXTRA = Set(),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = true, MUTANT = "none").*
}
module in_person_late {
  import invitation(MODE = "inPerson", LIFE = 3, EXTRA = Set("card"),
    FAULTS = 2, AWAY = 1, HIDES = Set(), LATE = true, MUTANT = "none").*
}
