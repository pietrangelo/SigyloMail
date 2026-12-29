// -*- mode: Bluespec; -*-
//
// E2E session, design v3 (design/e2e-session.md): the counters of the hybrid
// Double Ratchet. Claims 1-5 of section 9, the duplicate / diverged outcomes,
// the windows of skipped keys, the cap, "reply due" and forks after a rollback.
// Secrecy (claims 6-9) is in ratchet_secrecy.qnt.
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
// delays; the cap and the daily re-deposit of the last envelope; envelope 0
// of step 0 deposited again until step 1 is accepted (SW-132); reply due;
// new day (blobs, skipped keys and closed steps expire); invitation expiry;
// one rollback of one party (SW-075 says it cannot be recognised); an
// outsider with the slot keys injecting envelopes.
// Left out: bytes and sizes (claim 10), the cap of 1024 closed steps, the
// outer blob layer, confirmations of RFC 0001 section 9.3 (content is
// abstract), more than one rollback. Scaled: CAP 3-6 for 2000, WIN for 512
// with WIN >= RATE x LIFE as 512 >= 32 x 15, LIFE 2 days for 15, a key and a
// closed step live LIFE + 1 days (16). Bounded random exploration plus
// scripted walks: it shows violations, it proves nothing.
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
    last: Env, hasLast: bool, env0: Env, hasEnv0: bool, redepDay: int, rnd: int,
  }
  type Recv = { ok: bool, kind: str, why: str, p: Party, key: List[int], chainSteps: int, rootSteps: int, via: str }
  type Client = { dueSend: bool, dueRedep: bool }
  type Op = { op: str, w: str, st: int, n: int }
  type State = {
    a: Party, b: Party, ca: Client, cb: Client, pend: str -> Party,
    mailbox: Set[Env], today: int, nextId: int, sent: str -> int, today_: str -> int,
    snap: Party, snapped: bool, rolledBack: bool, pc: int,
    encLog: Set[{ chain: List[int], n: int, fresh: int, pt: int }],
    delivered: Set[{ to: str, step: int, n: int, rkey: List[int], skey: List[int], seq: int }],
    last: { what: str, kind: str, changed: bool, chainSteps: int, rootSteps: int, why: str }, notes: Set[str],
  }

  pure val NOCHAIN: List[int] = List()
  pure val NOENV: Env = { src: "", step: -9, pn: 0, n: 0, rid: 0, chain: NOCHAIN, fresh: 0, pt: 0, day: 0,
                          injected: false, redeposit: false }
  /// Alice: the public block (id 0) is her step -1, open while she holds its keys.
  pure val ALICE: Party = { inv: true, hist: List(0), sStep: -1, sOpen: false, sN: 0, sPn: 0, sRid: 0,
    sChain: NOCHAIN, rStep: -2, rN: 0, rRid: 0, rChain: NOCHAIN, skipped: Set(), closed: Set(), outbox: Set(),
    last: NOENV, hasLast: false, env0: NOENV, hasEnv0: false, redepDay: -1, rnd: 0 }
  /// Bruno: r = -1, an empty chain at position 0 (rule 1).
  pure val BRUNO: Party = { ...ALICE, inv: false, sStep: -2, rStep: -1, rnd: 50000 }
  pure val IDLE: Client = { dueSend: false, dueRedep: false }

  pure def peer(w: str): str = if (w == "A") "B" else "A"
  pure def party(st: State, w: str): Party = if (w == "A") st.a else st.b
  pure def withParty(st: State, w: str, p: Party): State = if (w == "A") { ...st, a: p } else { ...st, b: p }
  pure def client(st: State, w: str): Client = if (w == "A") st.ca else st.cb
  pure def withClient(st: State, w: str, c: Client): State = if (w == "A") { ...st, ca: c } else { ...st, cb: c }
  pure def win: int = if (MUTANT == "smallWindow") WIN / 2 else WIN
  pure def isPrefix(x: List[int], y: List[int]): bool = x.length() <= y.length() and x.indices().forall(i => x[i] == y[i])
  pure def compatible(x: List[int], y: List[int]): bool = isPrefix(x, y) or isPrefix(y, x)

  // Send (section 7): open "to be opened" now, derive, encrypt, keep the last envelope.
  pure def busy(st: State, w: str): bool = st.pend.keys().contains(w)
  pure def unpend(st: State, w: str): str -> Party = st.pend.keys().exclude(Set(w)).mapBy(k => st.pend.get(k))
  pure def canSend(p: Party): bool = if (p.sOpen) p.sN < CAP else p.rStep + 1 >= 0
  pure def atCap(p: Party): bool = p.sOpen and p.sN >= CAP and p.hasLast
  pure def encrypt(p: Party, w: str, rid: int, pt: int, day: int): (Party, Env) =
    val q = if (p.sOpen) p else {
      val h = p.hist.append(rid)
      { ...p, sStep: p.rStep + 1, sOpen: true, sN: 0, sPn: if (p.rStep >= 1) p.sN else 0, sRid: rid, sChain: h, hist: h }
    }
    val e = { src: w, step: q.sStep, pn: q.sPn, n: q.sN, rid: q.sRid, chain: q.sChain, day: day, pt: pt,
              fresh: if (MUTANT == "freshRndOnly") q.rnd else q.rnd * 100000 + pt, injected: false, redeposit: false }
    val first = q.sStep == 0 and q.sN == 0
    ({ ...q, sN: q.sN + 1, outbox: q.outbox.union(Set(e)), last: e, hasLast: true, rnd: q.rnd + 1,
       env0: if (first) e else q.env0, hasEnv0: q.hasEnv0 or first }, e)

  // Receive (section 7), on a candidate state.
  pure def store(p: Party, step: int, rid: int, chain: List[int], lo: int, hi: int, day: int): Party =
    val lo2 = if (hi - win > lo) hi - win else lo
    if (hi <= lo2) p else lo2.to(hi - 1).fold(p, (q, i) =>
      { ...q, skipped: q.skipped.union(Set({ step: step, rid: rid, chain: chain, n: i, day: day })) })
  /// Beyond TOTAL the lowest (step, n) go first.
  pure def evict(p: Party): Party = 0.to(2 * WIN).fold(p, (q, i) =>
    if (q.skipped.size() <= TOTAL) q else {
      val m = q.skipped.fold(1000000, (acc, k) => if (k.step * 1000 + k.n < acc) k.step * 1000 + k.n else acc)
      { ...q, skipped: q.skipped.filter(k => k.step * 1000 + k.n != m) }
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
  pure def candidate(w: str, p: Party, e: Env, day: int): Recv =
    val parseOk = and { e.step >= 0, e.step % 2 == (if (w == "A") 0 else 1), e.n >= 0, e.n < CAP,
                        e.pn >= 0, e.pn <= CAP or MUTANT == "noPnBound", e.step >= 2 or e.pn == 0 }
    if (not(parseOk)) refuse(p, "parse")
    else if (e.step < p.rStep) {
      // Rule 2: the digest of the closed step, then a stored key.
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
      else if (not((p.sOpen and p.sStep == p.rStep + 1) or (p.rStep == -2 and p.inv))) refuse(p, "notOpened")
      else if (e.pn < p.rN) refuse(p, "pn")
      else if (MUTANT == "noSkip" and (e.n > 0 or e.pn > p.rN)) refuse(p, "gap")
      else {
        val q1 = if (p.rStep >= 0) { ...store(p, p.rStep, p.rRid, p.rChain, p.rN, e.pn, day),
                   closed: p.closed.union(Set({ step: p.rStep, rid: p.rRid, day: day })) } else p
        val nc = p.hist.append(e.rid)
        val q2 = store(q1, e.step, e.rid, nc, 0, e.n, day)
        { ok: true, kind: "ok", why: "", key: nc, rootSteps: 1, via: "root",
          chainSteps: (if (p.rStep >= 0) e.pn - p.rN else 0) + e.n + 1,
          p: { ...q2, rStep: e.step, rRid: e.rid, rChain: nc, rN: e.n + 1, hist: nc, sOpen: false, inv: false,
               hasLast: false, hasEnv0: q2.hasEnv0 and e.step != 1 } }
      }
    }
    else refuse(p, "step")
  /// Rule 6 (tag) and rule 7 (commit, eviction).
  pure def receive(w: str, p: Party, e: Env, day: int): Recv =
    val c = candidate(w, p, e, day)
    if (not(c.ok)) c
    else if (MUTANT != "noTag" and c.key.append(e.n) != e.chain.append(e.n))
      { ...c, ok: false, kind: kindOf("tag"), why: "tag", p: if (MUTANT == "dirtyFailure") c.p else p }
    else { ...c, p: evict(c.p) }
  /// Reply due: accepted n = CAP - 1; or a duplicate of the current receiving
  /// step while our next step is open.
  pure def dueAfter(c: Client, p: Party, e: Env, r: Recv): Client =
    if (MUTANT == "noReplyDue") c else {
      dueSend: c.dueSend or (r.ok and e.n == CAP - 1),
      dueRedep: c.dueRedep or (r.kind == "duplicate" and e.step == p.rStep and p.sOpen and p.sStep == p.rStep + 1),
    }

  /// RFC 0001 section 7.2: before her session exists Alice finds only envelope 0
  /// (slot inv/B); the other slots derive from flow_seed.
  pure def findable(p: Party, w: str, e: Env): bool = not(w == "A" and p.rStep == -2 and e.n > 0)
  /// What a party deposits again without new mail.
  pure def redeposits(p: Party, c: Client, day: int): Set[Env] =
    (if (p.hasLast and (atCap(p) or c.dueRedep)) Set({ ...p.last, day: day, redeposit: true }) else Set())
      .union(if (p.hasEnv0) Set({ ...p.env0, day: day, redeposit: true }) else Set())
  pure def liveEnvs(st: State): Set[Env] =
    st.mailbox.union(st.a.outbox).union(st.b.outbox)
      .union(if (MUTANT == "noRedeposit") Set() else redeposits(st.a, st.ca, st.today).union(redeposits(st.b, st.cb, st.today)))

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
      if (client(acc, w).dueSend and canSend(party(acc, w))) {
        val pe = encrypt(party(acc, w), w, 9000 + round, 9500 + round, acc.today)
        withClient({ ...withParty(acc, w, pe._1), mailbox: acc.mailbox.union(Set(pe._2)) }, w, { ...client(acc, w), dueSend: false })
      } else acc)
  })

  // State machine: each action is one atomic step of a client.
  var s: State
  action init = s' = {
    a: ALICE, b: BRUNO, ca: IDLE, cb: IDLE, pend: Map(), mailbox: Set(), today: 0, nextId: 100,
    sent: Map("A" -> 0, "B" -> 0), today_: Map("A" -> 0, "B" -> 0), snap: ALICE, snapped: false, rolledBack: false,
    pc: 0, encLog: Set(), delivered: Set(), notes: Set(),
    last: { what: "init", kind: "", changed: false, chainSteps: 0, rootSteps: 0, why: "" },
  }
  pure def mark(st: State, what: str): State = { ...st, last: { ...st.last, what: what, kind: "", changed: false, chainSteps: 0, rootSteps: 0 } }
  pure def note(st: State, n: str): State = { ...st, notes: st.notes.union(Set(n)) }

  pure def doEncrypt(st: State, w: str): State =
    val pe = encrypt(party(st, w), w, st.nextId, st.nextId + 1, st.today)
    mark({ ...st, pend: st.pend.put(w, pe._1), nextId: st.nextId + 2, sent: st.sent.set(w, st.sent.get(w) + 1),
           encLog: st.encLog.union(Set({ chain: pe._2.chain, n: pe._2.n, fresh: pe._2.fresh, pt: pe._2.pt })) }, "encrypt")
  /// New state and blob in one transaction (SW-052); a due reply is now made.
  pure def doCommit(st: State, w: str): State =
    mark(withClient({ ...withParty(st, w, st.pend.get(w)), pend: unpend(st, w),
                      today_: st.today_.set(w, st.today_.get(w) + 1) }, w, { ...client(st, w), dueSend: false }), "commit")
  pure def doLeave(st: State, w: str): State =
    val p = party(st, w)
    mark({ ...withParty(st, w, { ...p, outbox: Set() }), mailbox: st.mailbox.union(p.outbox) }, "leave")
  pure def doRedeposit(st: State, w: str): State =
    val p = party(st, w)
    val c = client(st, w)
    mark(note(withClient({ ...withParty(st, w, { ...p, redepDay: st.today }), mailbox: st.mailbox.union(redeposits(p, c, st.today)) },
                         w, { ...c, dueRedep: false }), "redeposit"), "redeposit")
  pure def canRedeposit(st: State, w: str): bool =
    not(busy(st, w)) and MUTANT != "noRedeposit" and party(st, w).redepDay < st.today
      and redeposits(party(st, w), client(st, w), st.today).size() > 0
  pure def doReceive(st: State, w: str, e: Env): State =
    val p = party(st, w)
    val r = receive(w, p, e, st.today)
    val st1 = withClient(withParty(st, w, if (r.ok or MUTANT == "dirtyFailure") r.p else p), w, dueAfter(client(st, w), p, e, r))
    val ns = st.notes
      .union(if (r.ok and r.via == "skipped") Set("skippedUsed") else Set())
      .union(if (r.ok and e.redeposit) Set("openedByRedeposit") else Set())
      .union(if (r.kind == "duplicate") Set("duplicate") else Set())
      .union(if (r.kind == "diverged" and not(e.injected)) Set("diverged") else Set())
      // A fork read as a silent duplicate (the mid-chain rollback keeps compatible chains).
      .union(if (st.rolledBack and not(e.injected) and r.kind == "duplicate" and not(compatible(e.chain, p.hist)))
               Set("silentFork") else Set())
    { ...st1, nextId: st.nextId + 1, notes: ns,
      delivered: if (r.ok) st.delivered.union(Set({ to: w, step: e.step, n: e.n, rkey: r.key.append(e.n),
                                                   skey: e.chain.append(e.n), seq: st.nextId })) else st.delivered,
      last: { what: "receive", kind: r.kind, changed: party(st1, w) != p, chainSteps: r.chainSteps,
              rootSteps: r.rootSteps, why: r.why } }
  /// New day: blobs, skipped keys and closed steps expire; an unanswered invitation too.
  pure def age(p: Party, d: int): Party = { ...p, skipped: p.skipped.filter(k => d < k.day + LIFE + 1),
    closed: p.closed.filter(c => d < c.day + LIFE + 1), outbox: p.outbox.filter(e => e.day + LIFE > d) }
  pure def doTick(st: State): State =
    val d = st.today + 1
    mark({ ...st, today: d, today_: Map("A" -> 0, "B" -> 0), mailbox: st.mailbox.filter(e => e.day + LIFE > d),
           a: { ...age(st.a, d), inv: st.a.inv and not(st.a.rStep == -2 and d >= INV_LIFE) }, b: age(st.b, d),
           notes: st.notes.union(if (st.a.skipped.exists(k => d >= k.day + LIFE + 1)) Set("keyExpired") else Set()) }, "tick")
  pure def doRollback(st: State): State =
    mark(note({ ...withParty(st, ROLLBACK, st.snap), pend: unpend(st, ROLLBACK), rolledBack: true }, "rollback"), "rollback")

  action encryptMsg(w: str): bool = all {
    not(busy(s, w)), canSend(party(s, w)), s.today_.get(w) < RATE, s.sent.get(w) < MAX_SENDS, s' = doEncrypt(s, w) }
  action commitMsg(w: str): bool = all { busy(s, w), s' = doCommit(s, w) }
  action crash(w: str): bool = all { busy(s, w), s' = note(mark({ ...s, pend: unpend(s, w) }, "crash"), "crash") }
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
  action tick: bool = all { s.today < MAX_DAY, s' = doTick(s) }
  action snapshot: bool = all { ROLLBACK != "none", not(s.snapped), not(busy(s, ROLLBACK)),
    s' = mark({ ...s, snap: party(s, ROLLBACK), snapped: true }, "snapshot") }
  action rollback: bool = all { s.snapped, not(s.rolledBack), s' = doRollback(s) }
  action step = { nondet w = Set("A", "B").oneOf()
    any { encryptMsg(w), commitMsg(w), crash(w), leave(w), redeposit(w), deliver(w), inject(w), drop, tick, snapshot, rollback } }

  // Scripted walks: one operation per step, then stutter.
  pure def op(o: str, w: str, st: int, n: int): Op = { op: o, w: w, st: st, n: n }
  pure def apply(st: State, o: Op): State =
    if (o.op == "send") doLeave(doCommit(doEncrypt(st, o.w), o.w), o.w)
    else if (o.op == "lose") { val t = doCommit(doEncrypt(st, o.w), o.w)
                               withParty(t, o.w, { ...party(t, o.w), outbox: Set() }) }
    else if (o.op == "redep") (if (canRedeposit(st, o.w)) doRedeposit(st, o.w) else note(st, "stuck"))
    else if (o.op == "tick") doTick(st)
    else if (o.op == "snap") { ...st, snap: party(st, ROLLBACK), snapped: true }
    else if (o.op == "roll") doRollback(st)
    else {
      val es = st.mailbox.filter(e => e.src == peer(o.w) and e.step == o.st and e.n == o.n)
      if (es.size() == 0) note(st, "stuck")
      else doReceive(st, o.w, es.fold(NOENV, (acc, e) => if (e.pt >= acc.pt and not(e.redeposit and acc.pt == e.pt)) e else acc))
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
  action window = script([op("send", "B", 0, 0), op("send", "B", 0, 0), op("tick", "", 0, 0),
    op("send", "B", 0, 0), op("send", "B", 0, 0), op("recv", "A", 0, 3), op("recv", "A", 0, 0)])

  // Claims of section 9.
  pure def aliceExpired(st: State): bool = st.a.rStep == -2 and not(st.a.inv)
  /// Claim 1: a delivered message was opened with the writer's key.
  val agreement = s.delivered.forall(d => d.rkey == d.skey)
  /// Claim 2, SW-052: no (chain, n, fresh) encrypts two plaintexts, after a crash or a rollback too.
  val oneUse = s.encLog.forall(x => s.encLog.forall(y => (x.chain == y.chain and x.n == y.n and x.fresh == y.fresh) implies x.pt == y.pt))
  /// Claim 3: at most once per (reader, step, n), if the reader is not rolled back.
  val atMostOnce = s.delivered.forall(x => s.delivered.forall(y =>
    (x.to == y.to and x.step == y.step and x.n == y.n and not(s.rolledBack and x.to == ROLLBACK)) implies x.seq == y.seq))
  /// Claim 4: a refusal changes nothing ...
  val unchangedOnFailure = (s.last.what == "receive" and s.last.kind != "ok") implies not(s.last.changed)
  /// ... and costs at most one root step and 2 CAP - 1 chain steps (SW-074).
  val boundedCost = s.last.rootSteps <= 1 and s.last.chainSteps <= 2 * CAP - 1
  /// Claim 5: without a rollback, once blobs pass both ways and clients do only
  /// what is automatic, nobody waits at the cap, Alice has a session if Bruno
  /// wrote, and a new message of either side is accepted (unless the invitation
  /// expired unanswered).
  pure def acceptsNew(h: State, w: str): bool = not(canSend(party(h, w))) or {
    val pe = encrypt(party(h, w), w, 9900, 9901, h.today)
    receive(peer(w), party(h, peer(w)), pe._2, h.today).ok }
  val liveness = s.rolledBack or aliceExpired(s) or { val h = heal(s)
    and { not(atCap(h.a)), not(atCap(h.b)), h.a.rStep >= 0 or not(h.b.sOpen), acceptsNew(h, "A"), acceptsNew(h, "B") } }
  /// Section 7: an honest run never shows "diverged".
  val noFalseAlarm = s.rolledBack or not(s.notes.contains("diverged"))
  /// Section 7, SW-074: windows and eviction never drop a key whose blob can still arrive.
  val windowKeepsLive = s.rolledBack or aliceExpired(s) or liveEnvs(s).forall(e => {
    val rd = peer(e.src)
    s.delivered.exists(d => d.to == rd and d.step == e.step and d.n == e.n) or not(findable(party(s, rd), rd, e))
      or receive(rd, party(s, rd), e, s.today).ok })
  /// Section 7 Restore, SW-075: a fork shows up as "diverged" at the first
  /// message that gets through, at whichever side reads it.
  val forkSurfaces = not(s.notes.contains("silentFork"))
  val all_properties = and { agreement, oneUse, atMostOnce, unchangedOnFailure, boundedCost, liveness,
                             noFalseAlarm, windowKeepsLive, forkSurfaces }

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
  val W_oldKeyKept = not(s.pc >= 7 and s.last.kind == "ok" and s.delivered.size() == 2)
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
/// For the scripted walks fork2, heal3 and window.
module scripted {
  import ratchet(CAP = 3, WIN = 2, TOTAL = 4, LIFE = 2, RATE = 9, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "B", LOSSY = false, INJECT = false, MUTANT = "none").*
}
module scriptedWindow {
  import ratchet(CAP = 6, WIN = 4, TOTAL = 8, LIFE = 2, RATE = 2, INV_LIFE = 20, MAX_DAY = 20, MAX_SENDS = 20,
    ROLLBACK = "none", LOSSY = false, INJECT = false, MUTANT = "none").*
}
