// -*- mode: Bluespec; -*-
//
// E2E session, RFC 0003 (rfcs/0003-e2e-session.md): the counters
// of the hybrid Double Ratchet. Claims 1-5 of section 11, the duplicate and
// diverged outcomes, the windows of skipped keys, the cap, "reply due" and
// forks after a rollback. Secrecy (claims 6-9) is in ratchet_secrecy.qnt.
//
// Cryptography is an oracle on terms. A step's contribution (R_s with ek_s or
// ct_s) is a fresh id; RK is the list of the ids of every root step done; a
// chain is the RK that made it; a message key is (chain, n);
// fresh = H(mk, rnd, plaintext). The tag opens exactly when the reader derives
// the writer's (chain, n). rnd is a counter in the party's state, so a crash
// or a rollback repeats it: the worst case the design claims to survive.
//
// Modelled: Alice and Bruno; encrypt, commit and send as separate steps (a
// crash falls between them); a mailbox that loses, duplicates, reorders and
// delays; the cap and the daily repeat of the last envelope; envelope 0 of
// step 0, which travels only in inv/B and reaches the session only until Alice
// has one (SW-124, SW-146); reply due; new day (blobs, skipped keys and closed
// steps expire); invitation expiry; one rollback of one party (section 10 says
// it cannot be recognised); an outsider with the slot keys injecting envelopes.
//
// Assumed: Bruno may deposit envelope 0 again every day through the expiry
// day. SW-145 does not repeat it every day, so a reply lost after an OK is NOT
// covered: the `limit` on replyOnce shows that liveness then fails. A request
// to repeat after a duplicate is not saved (SW-121) and waits for the next day
// if today's repeat is spent. `today` is one for both parties: in reality each
// reads its own epoch document. A party taken back runs the new day at once
// (SW-027, SW-127). Liveness means "after enough days": `heal` ignores "once a day".
// Left out: bytes and sizes (claim 10), the cap of 1024 closed steps, invalid
// ek_s and X25519 zeros (SW-123, SW-111), the outer blob layer and its
// ACK_DELETE, slots dated the next day (SW-023: a key life of LIFE would pass
// here), the split of flows by session, confirmations of RFC 0001 section 9.3
// (content is abstract), the recovery day (SW-129, in ratchet_secrecy.qnt), more
// than one rollback; after one, liveness and the windows are not checked.
// A crash exists only between encrypt and commit: a receipt, a repeat and a new
// day are one atomic step each.
// Weak checks: a refusal without derivations (SW-120) costs zero because `refuse`
// says so: a constant, not a result. oneUse only restates SW-115, since `fresh`
// is injective by definition: it shows that the inputs of `fresh` are enough.
//
// Scaled: CAP 3-6 for 2000, LIFE 2 days for 15; a key and a closed step live
// LIFE + 1 days (16). In main and absent WIN = RATE x LIFE and TOTAL = 2 WIN:
// tighter than 512 > 32 x 15 and 2048 = 4 x 512. WIN < CAP < TOTAL as in the
// RFC, except in rollbackA/B, where CAP = WIN and the windows never cut, and in
// scriptedStore, where CAP > TOTAL so that one step fills the store. The
// scripted walks ignore RATE. Random walks hardly ever fill TOTAL: only the walk
// `evicts` exercises eviction. Bounded random exploration plus scripted walks:
// it shows violations, it proves nothing.
module ratchet {
  const CAP: int
  const WIN: int
  const TOTAL: int
  const LIFE: int
  const RATE: int
  const INV_LIFE: int
  const MAX_DAY: int
  const MAX_SENDS: int
  const ROLLBACK: str
  const LOSSY: bool
  const INJECT: bool
  const MUTANT: str

  type Env = { src: str, step: int, pn: int, n: int, rid: int, chain: List[int],
               fresh: int, pt: int, day: int, injected: bool, redeposit: bool }
  type Key = { step: int, rid: int, chain: List[int], n: int, day: int }
  type Closed = { step: int, rid: int, day: int }
  type Party = {
    inv: bool, hist: List[int],
    sStep: int, sOpen: bool, sN: int, sPn: int, sRid: int, sChain: List[int],
    rStep: int, rN: int, rRid: int, rChain: List[int],
    skipped: Set[Key], closed: Set[Closed], outbox: Set[Env],
    last: Env, hasLast: bool, env0: Env, hasEnv0: bool, env0Day: int, redepDay: int, dueSend: bool, rnd: int,
  }
  type Recv = { ok: bool, kind: str, why: str, p: Party, key: List[int], chainSteps: int, rootSteps: int, via: str }
  /// Asked after a refusal, so not part of the saved state (SW-121).
  type Client = { dueRedep: bool }
  type Op = { op: str, w: str, st: int, n: int }
  type State = {
    a: Party, b: Party, ca: Client, cb: Client, pend: str -> Party,
    mailbox: Set[Env], today: int, nextId: int, sent: str -> int, today_: str -> int, repeats: str -> int,
    snap: Party, snapped: bool, rolledBack: bool, pc: int,
    encLog: Set[{ chain: List[int], n: int, fresh: int, pt: int }],
    delivered: Set[{ to: str, step: int, n: int, rkey: List[int], skey: List[int], seq: int, pt: int }],
    last: { what: str, kind: str, changed: bool, chainSteps: int, rootSteps: int, why: str }, notes: Set[str],
  }

  pure val NOCHAIN: List[int] = List()
  pure val NOENV: Env = { src: "", step: -9, pn: 0, n: 0, rid: 0, chain: NOCHAIN, fresh: 0, pt: 0, day: 0,
                          injected: false, redeposit: false }
  /// Alice: the public block (id 0) is her step -1, open while she holds its keys.
  pure val ALICE: Party = { inv: true, hist: List(0), sStep: -1, sOpen: false, sN: 0, sPn: 0, sRid: 0,
    sChain: NOCHAIN, rStep: -2, rN: 0, rRid: 0, rChain: NOCHAIN, skipped: Set(), closed: Set(), outbox: Set(),
    last: NOENV, hasLast: false, env0: NOENV, hasEnv0: false, env0Day: -1, redepDay: -1, dueSend: false, rnd: 0 }
  /// Bruno: r = -1, an empty chain at position 0 (section 9).
  pure val BRUNO: Party = { ...ALICE, inv: false, sStep: -2, rStep: -1, rnd: 50000 }
  pure val IDLE: Client = { dueRedep: false }

  pure def peer(w: str): str = if (w == "A") "B" else "A"
  pure def party(st: State, w: str): Party = if (w == "A") st.a else st.b
  pure def withParty(st: State, w: str, p: Party): State = if (w == "A") { ...st, a: p } else { ...st, b: p }
  pure def client(st: State, w: str): Client = if (w == "A") st.ca else st.cb
  pure def withClient(st: State, w: str, c: Client): State = if (w == "A") { ...st, ca: c } else { ...st, cb: c }
  pure def win: int = if (MUTANT == "smallWindow") WIN / 2 else if (MUTANT == "wideWindow") 2 * WIN else WIN
  pure def isPrefix(x: List[int], y: List[int]): bool = x.length() <= y.length() and x.indices().forall(i => x[i] == y[i])
  pure def compatible(x: List[int], y: List[int]): bool = isPrefix(x, y) or isPrefix(y, x)

  // Send (section 8): open "to be opened" now, derive, encrypt, keep the last envelope.
  pure def busy(st: State, w: str): bool = st.pend.keys().contains(w)
  pure def unpend(st: State, w: str): str -> Party = st.pend.keys().exclude(Set(w)).mapBy(k => st.pend.get(k))
  /// Alice's keys live to the end of the day after this one (SW-132): day INV_LIFE - 1.
  pure def expiryDay: int = INV_LIFE - 2
  pure def canSend(p: Party, day: int): bool =
    if (p.sOpen) p.sN < CAP else p.rStep >= 0 or (p.rStep == -1 and (day <= expiryDay or MUTANT == "lateReply"))
  pure def atCap(p: Party): bool = p.sOpen and p.sN >= CAP and p.hasLast
  pure def encrypt(p: Party, w: str, rid: int, pt: int, day: int): (Party, Env) =
    val q = if (p.sOpen) p else {
      val h = p.hist.append(rid)
      { ...p, sStep: p.rStep + 1, sOpen: true, sN: 0, sPn: if (p.rStep >= 1) p.sN else 0, sRid: rid, sChain: h, hist: h }
    }
    val e = { src: w, step: q.sStep, pn: q.sPn, n: q.sN, rid: q.sRid, chain: q.sChain, day: day, pt: pt,
              fresh: if (MUTANT == "freshRndOnly") q.rnd else q.rnd * 100000 + pt, injected: false, redeposit: false }
    val first = q.sStep == 0 and q.sN == 0
    ({ ...q, sN: q.sN + 1, outbox: q.outbox.union(Set(e)), last: e, hasLast: true, rnd: q.rnd + 1, dueSend: false,
       env0Day: if (first) day else q.env0Day,
       env0: if (first) e else q.env0, hasEnv0: q.hasEnv0 or first }, e)

  // Receive (section 9), on a candidate state.
  pure def store(p: Party, step: int, rid: int, chain: List[int], lo: int, hi: int, day: int): Party =
    val lo2 = if (hi - win > lo) hi - win else lo
    if (hi <= lo2) p else lo2.to(hi - 1).fold(p, (q, i) =>
      { ...q, skipped: q.skipped.union(Set({ step: step, rid: rid, chain: chain, n: i, day: day })) })
  /// Beyond TOTAL the lowest (step, n) go first.
  pure def evict(p: Party): Party = 0.to(2 * WIN).fold(p, (q, i) =>
    if (q.skipped.size() <= TOTAL or MUTANT == "noEvict") q else {
      val sign = if (MUTANT == "evictHighest") -1 else 1
      val m = q.skipped.fold(1000000, (acc, k) => if (sign * (k.step * 1000 + k.n) < acc) sign * (k.step * 1000 + k.n) else acc)
      { ...q, skipped: q.skipped.filter(k => sign * (k.step * 1000 + k.n) != m) }
    })
  pure def kindOf(why: str): str =
    if (why == "invExpired") "none"
    else if (why == "noKey") (if (MUTANT == "duplicateAsDiverged") "diverged" else "duplicate")
    else "diverged"
  pure def refuse(p: Party, why: str): Recv =
    { ok: false, kind: kindOf(why), why: why, p: p, key: NOCHAIN, chainSteps: 0, rootSteps: 0, via: "" }
  pure def useSkipped(p: Party, e: Env): Recv =
    val ks = p.skipped.filter(k => k.step == e.step and k.rid == e.rid and k.n == e.n)
    if (ks.size() == 0) refuse(p, "noKey") else {
      val k = ks.fold({ step: 0, rid: 0, chain: NOCHAIN, n: 0, day: 0 }, (acc, x) => x)
      { ok: true, kind: "ok", why: "", p: { ...p, skipped: if (MUTANT == "keepUsedKey") p.skipped else p.skipped.exclude(Set(k)) },
        key: k.chain, chainSteps: 0, rootSteps: 0, via: "skipped" }
    }
  /// SW-120: step r + 2 needs our step r + 1, or the keys of the invitation.
  pure def nextOpened(p: Party): bool = (p.sOpen and p.sStep == p.rStep + 1) or (p.rStep == -2 and p.inv)
  pure def candidate(w: str, p: Party, e: Env, day: int): Recv =
    val parseOk = and { e.step >= 0, e.step % 2 == (if (w == "A") 0 else 1), e.n >= 0, e.n < CAP,
                        e.pn >= 0, e.pn <= CAP or MUTANT == "noPnBound", e.step >= 2 or e.pn == 0 }
    if (not(parseOk)) refuse(p, "parse")
    else if (e.step < p.rStep) {
      // SW-120: the digest of the closed step, then a stored key.
      val listed = p.closed.exists(c => c.step == e.step and c.rid == e.rid)
      if (not(listed) and MUTANT != "noClosedDigests") refuse(p, "closedDigest") else useSkipped(p, e)
    }
    else if (e.step == p.rStep) {
      if (e.rid != p.rRid) refuse(p, "digest")
      else if (e.n < p.rN) useSkipped(p, e)
      else if (MUTANT == "noSkip" and e.n > p.rN) refuse(p, "gap")
      else { ok: true, kind: "ok", why: "", p: { ...store(p, p.rStep, p.rRid, p.rChain, p.rN, e.n, day), rN: e.n + 1 },
             key: p.rChain, chainSteps: e.n - p.rN + 1, rootSteps: 0, via: "chain" }
    }
    else if (e.step == p.rStep + 2) {
      if (p.rStep == -2 and not(p.inv)) refuse(p, "invExpired")
      else if (not(nextOpened(p)) and MUTANT != "noOpenedCheck") refuse(p, "notOpened")
      else if (e.pn < p.rN and MUTANT != "noPnPosition") refuse(p, "pn")
      else if (MUTANT == "noSkip" and (e.n > 0 or e.pn > p.rN)) refuse(p, "gap")
      else {
        val q1 = if (p.rStep >= 0) { ...store(p, p.rStep, p.rRid, p.rChain, p.rN, e.pn, day),
                   closed: p.closed.union(Set({ step: p.rStep, rid: p.rRid, day: day })) } else p
        val nc = p.hist.append(e.rid)
        val q2 = store(q1, e.step, e.rid, nc, 0, e.n, day)
        { ok: true, kind: "ok", why: "", key: nc, rootSteps: 1, via: "root",
          chainSteps: (if (p.rStep >= 0) e.pn - p.rN else 0) + e.n + 1,
          p: { ...q2, rStep: e.step, rRid: e.rid, rChain: nc, rN: e.n + 1, hist: nc, sOpen: false,
               inv: p.inv and MUTANT == "invForever", hasLast: p.hasLast and MUTANT == "keepLast",
               hasEnv0: q2.hasEnv0 and (e.step != 1 or MUTANT == "keepEnv0") } }
      }
    }
    else refuse(p, "step")
  /// SW-124: accepting n = CAP - 1 of the current step asks for a reply, saved
  /// with the new state until our next step opens; nothing if it is open already.
  pure def askReply(p: Party, e: Env): Party =
    if (MUTANT == "noDueSend" or e.n != CAP - 1 or e.step != p.rStep) p
    else if (p.sOpen and MUTANT != "dueWhenOpen") p else { ...p, dueSend: true }
  /// Tag (SW-117), then commit and eviction (SW-122, SW-126).
  pure def receive(w: str, p: Party, e: Env, day: int): Recv =
    val c = candidate(w, p, e, day)
    if (not(c.ok)) c
    else if (MUTANT != "noTag" and c.key.append(e.n) != e.chain.append(e.n))
      { ...c, ok: false, kind: kindOf("tag"), why: "tag", p: if (MUTANT == "dirtyFailure") c.p else p }
    else { ...c, p: askReply(evict(c.p), e) }
  /// SW-124: a duplicate of the current receiving step while our next step is
  /// open asks for the last envelope. A new step ends the request.
  pure def dueAfter(c: Client, p: Party, e: Env, r: Recv): Client =
    if (MUTANT == "noDueRepeat" or r.p.rStep != p.rStep) IDLE else {
      dueRedep: c.dueRedep or (r.kind == "duplicate" and p.sOpen and p.sStep == p.rStep + 1
                               and (e.step == p.rStep or MUTANT == "dueForClosed")) }

  /// Envelope 0 of step 0 is the reply in inv/B; the other slots derive from
  /// flow_seed. Alice's session reads the first only before it exists, the
  /// others only after (SW-124, last paragraph).
  pure def findable(p: Party, w: str, e: Env): bool =
    w == "A" implies ((p.rStep == -2) == (e.step == 0 and e.n == 0))
  /// SW-119. Exceptions 1 and 2: the last envelope, at the cap or when due.
  pure def repeatsLast(p: Party, c: Client): bool = p.hasLast and (atCap(p) or c.dueRedep)
  /// Exception 3: envelope 0, through the expiry day (SW-132).
  pure def repeatsEnv0(p: Party, day: int): bool =
    p.hasEnv0 and (day <= expiryDay or MUTANT == "lateRepeat") and MUTANT != "replyOnce"
  pure def redeposits(p: Party, last: bool, first: bool, day: int): Set[Env] =
    (if (last) Set({ ...p.last, day: day, redeposit: true }) else Set())
      .union(if (first) Set({ ...p.env0, day: day, redeposit: true }) else Set())
  pure def allRedeposits(p: Party, c: Client, day: int): Set[Env] = redeposits(p, repeatsLast(p, c), repeatsEnv0(p, day), day)
  pure def liveEnvs(st: State): Set[Env] =
    st.mailbox.union(st.a.outbox).union(st.b.outbox)
      .union(if (MUTANT == "noRedeposit") Set() else allRedeposits(st.a, st.ca, st.today).union(allRedeposits(st.b, st.cb, st.today)))

  /// The session goes on without new mail: blobs pass in both directions and
  /// clients do only what the design makes automatic (re-deposits, reply due).
  pure def heal(st: State): State = 0.to(4).fold(st, (s0, round) => {
    val envs = liveEnvs(s0)
    val s1 = envs.fold(s0, (acc, e) => {
      val w = peer(e.src)
      val r = if (findable(party(acc, w), w, e)) receive(w, party(acc, w), e, acc.today) else refuse(party(acc, w), "invExpired")
      withClient(if (r.ok) withParty(acc, w, r.p) else acc, w, dueAfter(client(acc, w), party(acc, w), e, r))
    })
    Set("A", "B").fold({ ...s1, mailbox: s1.mailbox.union(envs) }, (acc, w) =>
      if (party(acc, w).dueSend and canSend(party(acc, w), acc.today)) {
        val pe = encrypt(party(acc, w), w, 9000 + round, 9500 + round, acc.today)
        { ...withParty(acc, w, pe._1), mailbox: acc.mailbox.union(Set(pe._2)) }
      } else acc)
  })

  // State machine: each action is one atomic step of a client.
  var s: State
  action init = s' = {
    a: ALICE, b: BRUNO, ca: IDLE, cb: IDLE, pend: Map(), mailbox: Set(), today: 0, nextId: 100,
    sent: Map("A" -> 0, "B" -> 0), today_: Map("A" -> 0, "B" -> 0), repeats: Map("A" -> 0, "B" -> 0), snap: ALICE, snapped: false, rolledBack: false,
    pc: 0, encLog: Set(), delivered: Set(), notes: Set(),
    last: { what: "init", kind: "", changed: false, chainSteps: 0, rootSteps: 0, why: "" },
  }
  pure def mark(st: State, what: str): State = { ...st, last: { ...st.last, what: what, kind: "", changed: false, chainSteps: 0, rootSteps: 0 } }
  pure def note(st: State, n: str): State = { ...st, notes: st.notes.union(Set(n)) }

  pure def doEncrypt(st: State, w: str): State =
    val pe = encrypt(party(st, w), w, st.nextId, st.nextId + 1, st.today)
    mark({ ...st, mailbox: if (MUTANT == "leaveBeforeCommit") st.mailbox.union(Set(pe._2)) else st.mailbox,
           pend: st.pend.put(w, pe._1), nextId: st.nextId + 2, sent: st.sent.set(w, st.sent.get(w) + 1),
           encLog: st.encLog.union(Set({ chain: pe._2.chain, n: pe._2.n, fresh: pe._2.fresh, pt: pe._2.pt })) }, "encrypt")
  /// New state and blob in one transaction (SW-052, SW-118); a due reply is now made.
  pure def doCommit(st: State, w: str): State =
    mark({ ...withParty(st, w, st.pend.get(w)), pend: unpend(st, w), today_: st.today_.set(w, st.today_.get(w) + 1) }, "commit")
  pure def doLeave(st: State, w: str): State =
    val p = party(st, w)
    mark({ ...withParty(st, w, { ...p, outbox: Set() }), mailbox: st.mailbox.union(p.outbox) }, "leave")
  /// The last envelope at most once a day, whatever asks for it (SW-119).
  pure def lastToday(st: State, w: str): bool =
    repeatsLast(party(st, w), client(st, w)) and (party(st, w).redepDay < st.today or MUTANT == "noDailyLimit")
  pure def env0Today(st: State, w: str): bool = repeatsEnv0(party(st, w), st.today) and party(st, w).env0Day < st.today
  pure def doRedeposit(st: State, w: str): State =
    val p = party(st, w)
    val l = lastToday(st, w)
    val z = env0Today(st, w)
    val q = { ...p, redepDay: if (l) st.today else p.redepDay, env0Day: if (z) st.today else p.env0Day }
    mark(note(withClient({ ...withParty(st, w, q), mailbox: st.mailbox.union(redeposits(p, l, z, st.today)),
                           repeats: if (l) st.repeats.set(w, st.repeats.get(w) + 1) else st.repeats },
                         w, if (l) IDLE else client(st, w)), "redeposit"), "redeposit")
  pure def canRedeposit(st: State, w: str): bool =
    not(busy(st, w)) and MUTANT != "noRedeposit" and (lastToday(st, w) or env0Today(st, w))
  pure def doReceive(st: State, w: str, e: Env): State =
    val p = party(st, w)
    val r = receive(w, p, e, st.today)
    val st1 = withClient(withParty(st, w, if (r.ok or MUTANT == "dirtyFailure") r.p else p), w, dueAfter(client(st, w), p, e, r))
    // SW-126: what this one receipt stored for a step.
    val stored = if (r.ok) r.p.skipped.exclude(p.skipped) else Set()
    val ns = st.notes
      .union(if (stored.exists(k => stored.filter(x => x.step == k.step).size() > WIN)) Set("wideSkip") else Set())
      .union(if (r.rootSteps > 0 and not(nextOpened(p))) Set("rootUnopened") else Set())
      .union(if (r.ok and r.via == "skipped") Set("skippedUsed") else Set())
      .union(if (r.ok and e.redeposit) Set("openedByRedeposit") else Set())
      .union(if (r.kind == "duplicate") Set("duplicate") else Set())
      .union(if (r.kind == "diverged" and not(e.injected)) Set("diverged") else Set())
      // A fork that opened a step of its own, read without a notice: another
      // chain taken for a duplicate, or a pn below what was already read.
      .union(if (st.rolledBack and not(e.injected) and or { r.kind == "duplicate" and not(compatible(e.chain, p.hist)),
                   r.ok and e.step == p.rStep + 2 and e.pn < p.rN }) Set("silentFork") else Set())
      // A fork inside an open chain: content lost as a duplicate.
      .union(if (st.rolledBack and not(e.injected) and r.kind == "duplicate"
                   and not(st.delivered.exists(d => d.to == w and d.pt == e.pt))) Set("lostAsDuplicate") else Set())
      .union(if (client(st1, w).dueRedep and not(client(st, w).dueRedep) and e.step != p.rStep) Set("staleDue") else Set())
      .union(if (r.ok and p.sOpen and e.step == p.rStep and e.n == CAP - 1) Set("lastWhenOpen") else Set())
    { ...st1, nextId: st.nextId + 1, notes: ns,
      delivered: if (r.ok) st.delivered.union(Set({ to: w, step: e.step, n: e.n, rkey: r.key.append(e.n),
                                                   skey: e.chain.append(e.n), seq: st.nextId, pt: e.pt })) else st.delivered,
      last: { what: "receive", kind: r.kind, changed: party(st1, w) != p, chainSteps: r.chainSteps,
              rootSteps: r.rootSteps, why: r.why } }
  /// New day: blobs, skipped keys and closed steps expire; an unanswered invitation too.
  pure def age(p: Party, d: int): Party = { ...p, inv: p.inv and (d < (if (MUTANT == "invEarly") INV_LIFE - 1 else INV_LIFE) or MUTANT == "invForever"),
    skipped: p.skipped.filter(k => MUTANT == "keysForever" or d < k.day + (if (MUTANT == "keysEarly") LIFE - 1 else LIFE + 1)),
    closed: p.closed.filter(c => MUTANT == "digestsForever" or d < c.day + (if (MUTANT == "digestsEarly") LIFE - 1 else LIFE + 1)),
    outbox: p.outbox.filter(e => e.day + LIFE > d) }
  /// SW-128: the new day waits for a send in progress (of either party, since `today` is one).
  pure def canTick(st: State): bool = st.pend.keys().size() == 0 or MUTANT == "tickWhileBusy"
  pure def doTick(st: State): State =
    val d = st.today + 1
    mark({ ...st, today: d, today_: Map("A" -> 0, "B" -> 0), repeats: Map("A" -> 0, "B" -> 0), mailbox: st.mailbox.filter(e => e.day + LIFE > d),
           a: age(st.a, d), b: age(st.b, d),
           notes: st.notes.union(if (st.a.skipped.exists(k => d >= k.day + LIFE + 1)) Set("keyExpired") else Set()) }, "tick")
  pure def doRollback(st: State): State =
    mark(note({ ...withClient(withParty(st, ROLLBACK, if (MUTANT == "oldDay") st.snap else age(st.snap, st.today)), ROLLBACK, IDLE), pend: unpend(st, ROLLBACK), rolledBack: true }, "rollback"), "rollback")

  action encryptMsg(w: str): bool = all {
    not(busy(s, w)), canSend(party(s, w), s.today), s.today_.get(w) < RATE, s.sent.get(w) < MAX_SENDS, s' = doEncrypt(s, w) }
  action commitMsg(w: str): bool = all { busy(s, w), s' = doCommit(s, w) }
  action crash(w: str): bool = all { busy(s, w),
    s' = note(mark({ ...withClient(if (MUTANT == "dueNotSaved") withParty(s, w, { ...party(s, w), dueSend: false }) else s, w, IDLE),
                     pend: unpend(s, w) }, "crash"), "crash") }
  action leave(w: str): bool = all { party(s, w).outbox.size() > 0, s' = doLeave(s, w) }
  action redeposit(w: str): bool = all { canRedeposit(s, w), s' = doRedeposit(s, w) }
  action deliver(w: str): bool = {
    val es = s.mailbox.filter(e => e.src == peer(w) and findable(party(s, w), w, e))
    all { not(busy(s, w)), es.size() > 0, nondet e = es.oneOf() s' = doReceive(s, w, e) }
  }
  action inject(w: str): bool = all { INJECT, not(busy(s, w)),
    nondet step = 0.to(5).oneOf()
    nondet n = 0.to(CAP - 1).oneOf()
    nondet pn = 0.to(2 * CAP + 1).oneOf()
    nondet rid = Set(party(s, w).rRid, -1).oneOf()
    s' = doReceive(s, w, { ...NOENV, src: peer(w), step: step, pn: pn, n: n, rid: rid, chain: List(-1), injected: true }) }
  action drop: bool = all { LOSSY, s.mailbox.size() > 0, nondet e = s.mailbox.oneOf() s' = mark({ ...s, mailbox: s.mailbox.exclude(Set(e)) }, "drop") }
  action tick: bool = all { s.today < MAX_DAY, canTick(s), s' = doTick(s) }
  action snapshot: bool = all { ROLLBACK != "none", not(s.snapped), not(busy(s, ROLLBACK)),
    s' = mark({ ...s, snap: party(s, ROLLBACK), snapped: true }, "snapshot") }
  action rollback: bool = all { s.snapped, not(s.rolledBack), s' = doRollback(s) }
  action step = { nondet w = Set("A", "B").oneOf()
    any { encryptMsg(w), commitMsg(w), crash(w), leave(w), redeposit(w), deliver(w), inject(w), drop, tick, snapshot, rollback } }

  // Scripted walks: one operation per step, then stutter.
  pure def op(o: str, w: str, st: int, n: int): Op = { op: o, w: w, st: st, n: n }
  pure def apply(st: State, o: Op): State =
    if (Set("send", "lose", "enc").contains(o.op) and not(canSend(party(st, o.w), st.today))) note(st, "stuck")
    else if (o.op == "enc") doEncrypt(st, o.w)
    else if (o.op == "commit") doLeave(doCommit(st, o.w), o.w)
    else if (o.op == "send") doLeave(doCommit(doEncrypt(st, o.w), o.w), o.w)
    else if (o.op == "lose") { val t = doCommit(doEncrypt(st, o.w), o.w)
                               withParty(t, o.w, { ...party(t, o.w), outbox: Set() }) }
    else if (o.op == "redep") (if (canRedeposit(st, o.w)) doRedeposit(st, o.w) else note(st, "stuck"))
    else if (o.op == "tick") (if (canTick(st)) doTick(st) else note(st, "stuck"))
    else if (o.op == "snap") { ...st, snap: party(st, ROLLBACK), snapped: true }
    else if (o.op == "roll") doRollback(st)
    else {
      val es = st.mailbox.filter(e => e.src == peer(o.w) and e.step == o.st and e.n == o.n)
      val e = es.fold(NOENV, (acc, x) => if (x.pt >= acc.pt and not(x.redeposit and acc.pt == x.pt)) x else acc)
      if (es.size() == 0 or not(findable(party(st, o.w), o.w, e))) note(st, "stuck") else doReceive(st, o.w, e)
    }
  action script(prog: List[Op]): bool =
    if (s.pc < prog.length()) s' = { ...apply(s, prog[s.pc]), pc: s.pc + 1 } else s' = s
  /// A fork two steps back (Bruno rolled back while step 2 was "to be opened"),
  /// read first by Alice, who is at step 4.
  action fork2 = script([op("send", "B", 0, 0), op("recv", "A", 0, 0), op("send", "A", 0, 0), op("recv", "B", 1, 0),
    op("snap", "B", 0, 0), op("send", "B", 0, 0), op("recv", "A", 2, 0), op("send", "A", 0, 0), op("recv", "B", 3, 0),
    op("send", "B", 0, 0), op("recv", "A", 4, 0), op("roll", "B", 0, 0), op("send", "B", 0, 0), op("recv", "A", 2, 0),
    op("send", "A", 0, 0), op("recv", "B", 5, 0)])
  /// Bruno at the cap, Alice's only reply lost, every blob expired: no new
  /// mail; reply due must restart the session.
  action heal3 = script([op("send", "B", 0, 0), op("send", "B", 0, 0), op("send", "B", 0, 0), op("recv", "A", 0, 0),
    op("recv", "A", 0, 2), op("lose", "A", 0, 0), op("tick", "", 0, 0), op("tick", "", 0, 0), op("tick", "", 0, 0),
    op("redep", "B", 0, 0), op("recv", "A", 0, 2), op("redep", "A", 0, 0), op("recv", "B", 1, 0)])
  /// Two messages a day for two days; the newest arrives first; the oldest is still alive.
  action window = script([op("send", "B", 0, 0), op("recv", "A", 0, 0), op("send", "B", 0, 0), op("send", "B", 0, 0),
    op("tick", "", 0, 0), op("send", "B", 0, 0), op("send", "B", 0, 0), op("recv", "A", 0, 4), op("recv", "A", 0, 1)])
  /// Keys and digests outlive the blobs: message 1 of a step closed
  /// yesterday opens; the key of message 2, never read, is gone on day 3.
  action late = script([op("send", "B", 0, 0), op("recv", "A", 0, 0), op("send", "B", 0, 0), op("send", "B", 0, 0),
    op("send", "A", 0, 0), op("recv", "B", 1, 0), op("send", "B", 0, 0), op("recv", "A", 2, 0), op("tick", "", 0, 0),
    op("recv", "A", 0, 1), op("tick", "", 0, 0), op("tick", "", 0, 0)])
  /// Old positions, lost for good, fill the store; the live ones must win.
  action evicts = script([op("send", "B", 0, 0), op("recv", "A", 0, 0), op("lose", "B", 0, 0), op("lose", "B", 0, 0),
    op("lose", "B", 0, 0), op("lose", "B", 0, 0), op("send", "B", 0, 0), op("recv", "A", 0, 5), op("send", "A", 0, 0),
    op("recv", "B", 1, 0), op("send", "B", 0, 0), op("send", "B", 0, 0), op("send", "B", 0, 0), op("recv", "A", 2, 2),
    op("send", "A", 0, 0), op("recv", "B", 3, 0), op("send", "B", 0, 0), op("send", "B", 0, 0), op("send", "B", 0, 0),
    op("recv", "A", 4, 2), op("recv", "A", 4, 0)])
  /// Bruno's step is full and he reads a duplicate twice: one repeat that day.
  action fullStep = script([op("send", "B", 0, 0), op("recv", "A", 0, 0), op("send", "A", 0, 0), op("recv", "B", 1, 0),
    op("lose", "B", 0, 0), op("lose", "B", 0, 0), op("lose", "B", 0, 0), op("recv", "B", 1, 0), op("redep", "B", 0, 0),
    op("recv", "B", 1, 0), op("redep", "B", 0, 0)])
  /// Alice reads position CAP - 1 with her next step already open, then a
  /// duplicate of the step she has closed.
  action openStep = script([op("send", "B", 0, 0), op("recv", "A", 0, 0), op("send", "B", 0, 0), op("send", "B", 0, 0),
    op("send", "A", 0, 0), op("recv", "A", 0, 2), op("recv", "B", 1, 0), op("send", "B", 0, 0), op("recv", "A", 2, 0),
    op("send", "A", 0, 0), op("recv", "A", 0, 2)])
  /// Bruno rolled back inside an open chain: silent at the repeated position ...
  action forkInChain = script([op("send", "B", 0, 0), op("recv", "A", 0, 0), op("snap", "B", 0, 0), op("send", "B", 0, 0),
    op("recv", "A", 0, 1), op("roll", "B", 0, 0), op("send", "B", 0, 0), op("recv", "A", 0, 1)])
  /// ... and diverged when he then opens a step whose pn is below what Alice read.
  action forkPn = script([op("send", "B", 0, 0), op("recv", "A", 0, 0), op("snap", "B", 0, 0), op("send", "B", 0, 0),
    op("recv", "A", 0, 1), op("send", "A", 0, 0), op("roll", "B", 0, 0), op("recv", "B", 1, 0), op("send", "B", 0, 0),
    op("recv", "A", 2, 0)])

  /// The mirror of fork2: Alice rolled back while step 1 was "to be opened",
  /// read by Bruno, who is at step 3; then she cannot read his step 4.
  action forkA = script([op("send", "B", 0, 0), op("recv", "A", 0, 0), op("snap", "A", 0, 0), op("send", "A", 0, 0),
    op("recv", "B", 1, 0), op("send", "B", 0, 0), op("recv", "A", 2, 0), op("send", "A", 0, 0), op("recv", "B", 3, 0),
    op("roll", "A", 0, 0), op("send", "A", 0, 0), op("recv", "B", 1, 0), op("send", "B", 0, 0), op("recv", "A", 4, 0)])
  /// Bruno, rolled back to "step 2 to be opened", reads step 3: he refuses it before deriving.
  action unopened = script([op("send", "B", 0, 0), op("recv", "A", 0, 0), op("send", "A", 0, 0), op("recv", "B", 1, 0),
    op("snap", "B", 0, 0), op("send", "B", 0, 0), op("recv", "A", 2, 0), op("send", "A", 0, 0), op("roll", "B", 0, 0),
    op("recv", "B", 3, 0)])
  /// Days pass while Alice is sending; her stored key must not come back with the commit.
  action busyDay = script([op("send", "B", 0, 0), op("recv", "A", 0, 0), op("send", "B", 0, 0), op("send", "B", 0, 0),
    op("recv", "A", 0, 2), op("enc", "A", 0, 0), op("tick", "", 0, 0), op("tick", "", 0, 0), op("tick", "", 0, 0),
    op("commit", "A", 0, 0)])
  /// The mirror: Bruno is sending.
  action busyDayB = script([op("send", "B", 0, 0), op("recv", "A", 0, 0), op("send", "A", 0, 0), op("send", "A", 0, 0),
    op("recv", "B", 1, 1), op("enc", "B", 0, 0), op("tick", "", 0, 0), op("tick", "", 0, 0), op("tick", "", 0, 0),
    op("commit", "B", 0, 0)])
  /// A stored key does not come back with a disk image three days old either.
  action oldImage = script([op("send", "B", 0, 0), op("recv", "A", 0, 0), op("send", "A", 0, 0), op("send", "A", 0, 0),
    op("recv", "B", 1, 1), op("snap", "B", 0, 0), op("tick", "", 0, 0), op("tick", "", 0, 0), op("tick", "", 0, 0),
    op("roll", "B", 0, 0)])
  /// Bruno repeats envelope 0 on the expiry day, and not on the day after.
  action lastDay = script([op("send", "B", 0, 0), op("tick", "", 0, 0), op("redep", "B", 0, 0), op("tick", "", 0, 0),
    op("redep", "B", 0, 0)])
  /// Bruno tries to reply the day after the expiry day; a day later Alice's keys go.
  action tooLate = script([op("tick", "", 0, 0), op("tick", "", 0, 0), op("send", "B", 0, 0), op("tick", "", 0, 0)])
  /// Bruno's only reply is lost.
  action lostReply = script([op("lose", "B", 0, 0)])

  // Claims of section 11.
  pure def aliceExpired(st: State): bool = st.a.rStep == -2 and st.today > expiryDay
  /// Claim 1: a delivered message was opened with the writer's key.
  val agreement = s.delivered.forall(d => d.rkey == d.skey)
  /// Claim 2, SW-115: no (chain, n, fresh) encrypts two plaintexts, after a crash or a rollback too.
  val oneUse = s.encLog.forall(x => s.encLog.forall(y => (x.chain == y.chain and x.n == y.n and x.fresh == y.fresh) implies x.pt == y.pt))
  /// Claim 3: at most once per (reader, step, n), if the reader is not rolled back.
  val atMostOnce = s.delivered.forall(x => s.delivered.forall(y =>
    (x.to == y.to and x.step == y.step and x.n == y.n and not(s.rolledBack and x.to == ROLLBACK)) implies x.seq == y.seq))
  /// Claim 4: a refusal changes nothing ...
  val unchangedOnFailure = (s.last.what == "receive" and s.last.kind != "ok") implies not(s.last.changed)
  /// ... and costs at most one root step and 2 CAP - 1 chain steps (SW-121).
  val boundedCost = s.last.rootSteps <= 1 and s.last.chainSteps <= 2 * CAP - 1
  /// Claim 5: without a rollback, once blobs pass both ways and clients do only
  /// what is automatic, nobody waits at the cap, Alice has a session if Bruno
  /// wrote, and a new message of either side is accepted (unless the invitation
  /// expired unanswered: past the expiry day nothing is promised).
  pure def acceptsNew(h: State, w: str): bool = not(canSend(party(h, w), h.today)) or {
    val pe = encrypt(party(h, w), w, 9900, 9901, h.today)
    receive(peer(w), party(h, peer(w)), pe._2, h.today).ok }
  val liveness = s.rolledBack or aliceExpired(s) or { val h = heal(s)
    and { not(atCap(h.a)), not(atCap(h.b)), h.a.rStep >= 0 or not(h.b.sOpen), acceptsNew(h, "A"), acceptsNew(h, "B") } }
  /// SW-124: an honest run never shows "diverged".
  val noFalseAlarm = s.rolledBack or not(s.notes.contains("diverged"))
  /// SW-126, SW-127: windows and eviction never drop a key whose blob can still arrive.
  /// SW-132: so are Alice's keys through the day after the expiry day.
  val windowKeepsLive = s.rolledBack or (s.a.rStep == -2 and s.today > expiryDay + 1) or liveEnvs(s).forall(e => {
    val rd = peer(e.src)
    s.delivered.exists(d => d.to == rd and d.step == e.step and d.n == e.n) or not(findable(party(s, rd), rd, e))
      or receive(rd, party(s, rd), e, s.today).ok })
  /// Section 10, Restore: a fork that has opened a step of its own is never read
  /// in silence. Inside an open chain it is: see forkAlwaysShows.
  val forkSurfaces = not(s.notes.contains("silentFork"))
  /// SW-124: a reply is due exactly while the current receiving step is known to
  /// be full and our next step is not open; a repeat only for the current step.
  pure def dueRight(p: Party): bool = p.dueSend == (p.rStep >= 0 and p.rN == CAP and not(p.sOpen))
  val replyDue = and { dueRight(s.a), dueRight(s.b), not(s.notes.contains("staleDue")),
    Set("A", "B").forall(w => client(s, w).dueRedep implies (party(s, w).sOpen and party(s, w).hasLast)) }
  /// SW-119: one repeat of the last envelope a day, if that day is not rolled back.
  val repeatOnce = s.rolledBack or Set("A", "B").forall(w => s.repeats.get(w) <= 1)
  /// SW-126: one skip stores at most WIN keys of a step.
  val windowsBounded = not(s.notes.contains("wideSkip"))
  /// SW-127: closed steps are at most LIFE days old.
  val closedBounded = Set(s.a, s.b).forall(p => p.closed.forall(c => s.today <= c.day + LIFE))
  /// SW-118: an envelope outside is already counted in the saved state, unless its sender was rolled back.
  val savedFirst = s.mailbox.forall(e => (s.rolledBack and e.src == ROLLBACK) or {
    val p = party(s, e.src)
    p.sStep > e.step or (p.sStep == e.step and p.sN > e.n) })
  /// SW-119: the last envelope goes with a message of the next step, envelope 0 with step 1.
  val envelopesDeleted = Set(s.a, s.b).forall(p => (p.hasLast implies p.last.step > p.rStep) and (p.hasEnv0 implies p.rStep < 1))
  /// SW-130, SW-132: envelope 0 is never put in a slot of a day after the expiry day.
  val replyInTime = s.mailbox.union(s.b.outbox).forall(e => (e.step == 0 and e.n == 0) implies e.day <= expiryDay)
  /// SW-132, SW-138: the keys of the invitation go at the first valid reply, or
  /// at the end of the day after the expiry day.
  val invitationDeleted = s.a.inv implies (s.a.rStep == -2 and s.today <= expiryDay + 1)
  /// SW-120: no root step r + 2 before our step r + 1, not even for a message then refused.
  val openedInOrder = not(s.notes.contains("rootUnopened"))
  /// SW-126, SW-127: skipped keys are at most TOTAL and at most LIFE days old.
  val keysBounded = Set(s.a, s.b).forall(p => p.skipped.size() <= TOTAL and p.skipped.forall(k => s.today <= k.day + LIFE))
  val all_properties = and { agreement, oneUse, atMostOnce, unchangedOnFailure, boundedCost, liveness,
                             noFalseAlarm, windowKeepsLive, forkSurfaces, replyDue, repeatOnce, keysBounded,
                             windowsBounded, closedBounded, savedFirst, envelopesDeleted, replyInTime,
                             invitationDeleted, openedInOrder }
  /// Declared limit (section 10): false. Only missing confirmations reveal it.
  val forkAlwaysShows = not(s.notes.contains("lostAsDuplicate") and not(s.notes.contains("diverged")))

  // Scenarios, negated: each must be violated somewhere.
  val W_skippedUsed = not(s.notes.contains("skippedUsed"))
  val W_keyExpired = not(s.notes.contains("keyExpired"))
  val W_duplicate = not(s.notes.contains("duplicate"))
  val W_crashThenDelivered = not(s.notes.contains("crash") and s.delivered.size() >= 2)
  val W_refusedByTag = not(s.last.why == "tag")
  val W_redepositOpens = not(s.notes.contains("openedByRedeposit"))
  val W_bothCapped = not(atCap(s.a) and atCap(s.b))
  val W_costlyRefusal = not(s.last.kind == "diverged" and s.last.rootSteps == 1)
  val W_rolledBack = not(s.rolledBack)
  val W_forkDiverged = not(s.rolledBack and not(compatible(s.a.hist, s.b.hist)) and s.notes.contains("diverged"))
  val W_healedNoMail = not(s.b.rStep == 1 and s.sent.get("A") == 1 and s.notes.contains("redeposit"))
  val W_oldKeyKept = not(s.pc >= 9 and s.last.kind == "ok" and s.delivered.size() == 3)
  val W_evictedOldest = not(s.pc >= 21 and s.last.kind == "ok" and s.delivered.size() == 7)
  val W_fullAnswersOnce = not(s.pc >= 11 and atCap(s.b) and s.cb.dueRedep and s.repeats.get("B") == 1)
  val W_lastWhenOpen = not(s.notes.contains("lastWhenOpen") and s.last.kind == "duplicate" and s.a.rStep == 2)
  val W_pnDiverged = not(s.last.why == "pn")
  val W_notOpened = not(s.last.why == "notOpened")
  val W_dayWaits = not(busy(s, "A") and s.a.skipped.size() > 0 and s.notes.contains("stuck"))
  val W_closedGone = not(s.a.rStep == 2 and s.a.closed.size() == 0)
  val W_repeatLastDay = not(s.today > expiryDay and s.mailbox.exists(e => e.redeposit and e.step == 0 and e.day == expiryDay))
  val W_invitationExpired = not(s.a.rStep == -2 and not(s.a.inv))
  val W_replyDue = not(s.a.dueSend and s.notes.contains("crash"))
}

/// The design, scaled.
module main {
  import ratchet(CAP = 6, WIN = 4, TOTAL = 8, LIFE = 2, RATE = 2, INV_LIFE = 4, MAX_DAY = 8, MAX_SENDS = 8,
    ROLLBACK = "none", LOSSY = true, INJECT = true, MUTANT = "none").*
}
/// No loss, only absence: caps are reached quickly and blobs expire unread.
module absent {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 1, INV_LIFE = 6, MAX_DAY = 10, MAX_SENDS = 6,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "none").*
}
/// One rollback of Alice or of Bruno (rnd included).
module rollbackA {
  import ratchet(CAP = 4, WIN = 4, TOTAL = 8, LIFE = 2, RATE = 2, INV_LIFE = 6, MAX_DAY = 5, MAX_SENDS = 7,
    ROLLBACK = "A", LOSSY = true, INJECT = false, MUTANT = "none").*
}
module rollbackB {
  import ratchet(CAP = 4, WIN = 4, TOTAL = 8, LIFE = 2, RATE = 2, INV_LIFE = 6, MAX_DAY = 5, MAX_SENDS = 7,
    ROLLBACK = "B", LOSSY = true, INJECT = false, MUTANT = "none").*
}
/// For the scripted walks, except those that need wider windows.
module scripted {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "none").*
}
/// The same, with Alice rolled back.
module scriptedA {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "A", LOSSY = false, INJECT = false, MUTANT = "none").*
}
/// The invitation expires on day 1; Alice's keys go at the end of day 2.
module scriptedInvite {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 3, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "none").*
}
/// Not a bug: without the assumption that envelope 0 is repeated every day.
module replyOnce {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "replyOnce").*
}
module scriptedWindow {
  import ratchet(CAP = 6, WIN = 4, TOTAL = 8, LIFE = 2, RATE = 2, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "none").*
}

/// More positions than the store holds.
module scriptedStore {
  import ratchet(CAP = 6, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "none").*
}
