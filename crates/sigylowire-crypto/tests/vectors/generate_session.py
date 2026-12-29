"""Rebuilds the end-to-end session vectors from the text of the design "E2E session: hybrid
handshake and ratchet (design v3.1)", independently of the Rust code. "§" refers to that text.

Run from this directory, in a virtual environment kept outside the repository:
    python3 -m venv /tmp/v && /tmp/v/bin/pip install kyber-py==1.2.0 cryptography==51.0.1
    /tmp/v/bin/python generate_session.py            writes session_v1.txt
    /tmp/v/bin/python generate_session.py --check    regenerates, compares, attacks the state machine

This is a reference for tests, not for use: nothing here is constant time or erased from memory.
kyber-py makes ML-KEM keys and ciphertexts, `cryptography` decapsulates and checks each public key,
so every KEM secret in a conversation is agreed between two libraries.

Format: one `name = hex` per line, lowercase, bytes in wire order. Lines starting with `#` and
empty lines carry no data. Names are unique. Numbers are u32 unless a size is given.

Random inputs. Each is SHA-256 of its own name in the file, as ASCII: for example
`step0.msg1.rnd` = SHA-256("step0.msg1.rnd"). They are:
    oob_secret, auth_hash       what RFC 0001 §7.2 hands over
    IK_A.private, PK_A.private  X25519 private keys, before clamping; IK_B, EK_B likewise
    ek_A.d, ek_A.z              the 64-byte ML-KEM seed is d | z, as in FIPS 203
    step0.m                     ML-KEM encapsulation randomness of ct_0; step2.m, step4.m likewise
    step<s>.R.private           ratchet key of step s
    step<s>.d, step<s>.z        ML-KEM seed of ek_s, s odd
    step<s>.msg<n>.rnd          hedged into `fresh`, never sent

Other names:
    script              the events in order, 4 bytes each: 00 send or 01 receive, step, n, day.
                        Even steps are sent by Bruno. Each side runs the "new day" transition when the
                        day of its event is later than its own. Alice made her block on day 99.
                        step0.msg1 arrives after step 2 has been opened (its key was stored by a gap
                        in n), step2.msg2 after step 4 (stored by pn).
    block_sha256, th    §3; dh1, dh2, dh3 are the three DH of `ikm` in order, ss_0 the KEM secret
    RK_h, flow_seed     §3
    step<s>.R.public .kem_sha256
    step<s>.dh .ss .RK .CK_0        the root step, §4: ss only for s even, >= 2; RK is RK', CK_0 the
                        first chain key
    step<s>.msg<n>.{pn,mk,fresh}
    step<s>.msg<n>.envelope_sha256  a test that injects the random inputs rebuilds all 5840 bytes
    alice.recovery_day, bruno.recovery_day      after the whole script, §7

Samples: one envelope each, for a receiver taken from the middle of the script. A sample works on a
copy: it changes neither the script nor the other samples. The comment line above it says what it is.
    sample<i>.at        1 byte: how many events of the script happen first
    sample<i>.receiver  1 byte: 00 Bruno, 01 Alice. At 03 Alice has only her invitation.
    sample<i>.after     1 byte: a sample to deliver first, on the same copy; ff for none
    sample<i>.day       run "new day" with it before the envelope
    sample<i>.outcome   1 byte: 00 accepted, 01 duplicate, 02 diverged
    sample<i>.reply_due 1 byte: 00 no, 01 send a message, 02 deposit our last envelope again.
                        01 also when an earlier envelope made it due and the request is still saved.
The envelope is either a message of the script or a forged one, with a valid tag under the right keys,
so that only the rule named can refuse it:
    sample<i>.message   2 bytes, step and n, of the message in the script; or
    sample<i>.start     envelope[0..80],
    sample<i>.kem       only if it is not the kem of that step in the script,
    sample<i>.tag       and `c` is 4096 zero bytes
    sample<i>.plaintext_sha256      if a forged one is accepted

Plaintext byte i of message n of step s, for i in 0..4096: (7 * i + 31 * s + n + 3) mod 251.

Readings chosen where the text leaves a choice:
    - the 512-position windows limit what one skip stores: keys stored before stay;
    - the last envelope is deleted when the next step is opened, by whichever message opens it;
    - n = 1999 with our next step already open makes a reply due, but there is nothing to save;
    - the two reasons to deposit the last envelope again share one day: at most once a day in all.
"""
import copy
import hmac
import random
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from kyber_py.ml_kem import ML_KEM_1024

from generate import expand, mac, sha256

LABEL = b"SigyloWire/1/e2e/"
VERSION = bytes([1, 1, 0, 0])
EK, CT, KEM, PLAINTEXT, SIGNED, ENVELOPE, BLOCK = 1568, 1568, 1632, 4096, 5808, 5840, 1636
KEY_DAYS = 16
COST = Counter()  # root and chain steps, to check claim 4
ACCEPTED, DUPLICATE, DIVERGED = 0, 1, 2
NOT_DUE, SEND_REPLY, DEPOSIT_AGAIN = 0, 1, 2


class Limits(NamedTuple):
    chain: int = 2000   # messages in a step
    window: int = 512   # keys that one skip may store
    stored: int = 2048  # keys in a session
    closed: int = 1024  # steps whose digest is kept


class Refused(Exception):
    """`kind` is what the client may tell apart. The text is for the reader of a test only."""

    def __init__(self, why, kind=DIVERGED):
        super().__init__(why)
        self.kind = kind


class AwaitingReply(Exception):
    """The chain is at the cap: deposit `last_envelope` again, once a day."""


def need(condition, why, kind=DIVERGED):
    if not condition:
        raise Refused(why, kind)


# Primitives.

extract = mac  # RFC 5869, section 2.2: extract(salt, ikm)


def expand64(prk, info):
    okm = expand(prk, info, 64)
    return okm[:32], okm[32:]


def chacha20(key, data):
    """Counter 0 and nonce 0: the library takes counter (4, little-endian) | nonce (12)."""
    return Cipher(algorithms.ChaCha20(key, bytes(16)), mode=None).encryptor().update(data)


def u32(number):
    return number.to_bytes(4, "big")


def public(private):
    return X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()


def dh(private, peer):
    try:
        return X25519PrivateKey.from_private_bytes(private).exchange(X25519PublicKey.from_public_bytes(peer))
    except ValueError:
        raise Refused("all-zero X25519 result") from None


def kem_public(seed):
    ek, _ = ML_KEM_1024.key_derive(seed)
    assert ek == MLKEM1024PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
    return ek


def check_ek(ek):
    """FIPS 203, section 7.2, modulus check: every 12-bit coefficient is below q."""
    packed = int.from_bytes(ek[:-32], "little")
    canonical = all((packed >> (12 * i)) & 0xFFF < 3329 for i in range(1024))
    try:
        MLKEM1024PublicKey.from_public_bytes(ek)
        accepted = True
    except ValueError:
        accepted = False
    assert canonical == accepted, "the library disagrees on the modulus check"
    need(canonical, "invalid ek")


def encapsulate(ek, m):
    check_ek(ek)
    return ML_KEM_1024._encaps_internal(ek, m)


def decapsulate(seed, ct):
    return MLKEM1024PrivateKey.from_seed_bytes(seed).decapsulate(ct)


# Derivations, §3 to §5. `trace`, a dict, collects the intermediates for the vectors.

def handshake(oob_secret, auth_hash, block, kem_0, dh1, dh2, dh3, ss_0, trace):
    th = sha256(LABEL + b"transcript" + auth_hash + block + kem_0)
    hs = extract(oob_secret, LABEL + b"handshake" + dh1 + dh2 + dh3 + ss_0)
    root, flow_seed = expand64(hs, LABEL + b"session" + th)
    trace |= {"dh1": dh1, "dh2": dh2, "dh3": dh3, "ss_0": ss_0, "th": th, "hs": hs, "RK_h": root}
    trace |= {"flow_seed": flow_seed}
    return th, root, flow_seed


def root_step(root, th, step, secret, ss, R, R_before, kem, trace):
    COST["root"] += 1
    prk = extract(root, secret + ss)
    root, chain = expand64(prk, LABEL + b"root" + th + u32(step) + R + R_before + sha256(kem))
    trace |= {"dh": secret} | ({"ss": ss} if ss else {}) | {"root_prk": prk, "RK": root, "CK_0": chain}
    return root, chain


def chain_step(chain):
    COST["chain"] += 1
    return expand64(chain, LABEL + b"chain")


def message_keys(mk, fresh, trace):
    ke, km = expand64(mk, LABEL + b"message" + fresh)
    trace |= {"mk": mk, "fresh": fresh, "ke": ke, "km": km}
    return ke, km


def seal(th, mk, step, pn, n, rnd, R, kem, plaintext, trace):
    fresh = expand(mk, LABEL + b"fresh" + rnd + plaintext, 32)
    ke, km = message_keys(mk, fresh, trace)
    return tagged(th, km, step, pn, n, fresh, R, kem, chacha20(ke, plaintext))


def tagged(th, km, step, pn, n, fresh, R, kem, c):
    signed = VERSION + u32(step) + u32(pn) + u32(n) + fresh + R + kem + c
    assert len(signed) == SIGNED
    return signed + mac(km, LABEL + b"tag" + th + signed)


@dataclass
class Envelope:
    """§7, receive, point 1."""
    raw: bytes

    def __post_init__(self):
        raw = self.raw
        need(len(raw) == ENVELOPE and raw[:4] == VERSION, "length, version, suite or reserved bytes")
        self.step, self.pn, self.n = (int.from_bytes(raw[i:i + 4], "big") for i in (4, 8, 12))
        self.fresh, self.R, self.kem = raw[16:48], raw[48:80], raw[80:1712]
        self.digest = sha256(self.R + self.kem)

    def check(self, sender_parity, limits):
        need(self.step % 2 == sender_parity, "parity")
        need(self.n < limits.chain and self.pn <= limits.chain, "n or pn over the limit")
        need(self.step > 1 or self.pn == 0, "pn in step 0 or 1")
        need(self.step == 0 or self.kem[CT:] == bytes(64), "padding of kem")

    def open(self, th, mk, trace):
        ke, km = message_keys(mk, self.fresh, trace)
        tag = mac(km, LABEL + b"tag" + th + self.raw[:SIGNED])
        need(hmac.compare_digest(tag, self.raw[SIGNED:]), "tag")
        return chacha20(ke, self.raw[1712:SIGNED])


# The session, §6 and §7. A transition works on a copy and returns it: the caller's state never changes.

@dataclass
class Session:
    parity: int                 # of the steps we send: 0 Bruno, 1 Alice
    th: bytes
    root: bytes
    today: int
    recovery_day: int
    # Sending. chain None means "to be opened": then `sent` still counts the messages of step
    # `send_step`, the `pn` of the step to open.
    send_step: int
    send_chain: bytes | None
    sent: int
    pn: int
    R_private: bytes | None     # of send_step, until the peer answers it
    kem: bytes
    seed: bytes | None          # Alice only
    seed_day: int               # Alice only
    last_envelope: bytes | None
    first_envelope: bytes | None    # Bruno only, until step 1 is accepted: SW-132
    owes_reply: bool = field(default=False, kw_only=True)       # saved until our next step is open
    deposited_again: int = field(default=-1, kw_only=True)      # the day of the last repeated deposit
    # Receiving. `position` is the next n of the chain.
    recv_step: int
    recv_chain: bytes | None
    position: int
    digest: bytes
    peer_R: bytes
    peer_ek: bytes | None       # Bruno only
    skipped: dict = field(default_factory=dict)  # (step, n) -> (mk, day stored)
    closed: dict = field(default_factory=dict)   # step -> (digest, day closed)
    limits: Limits = Limits()

    def candidate(self):
        new = copy.copy(self)
        new.skipped, new.closed = dict(self.skipped), dict(self.closed)
        return new

    def new_day(self, today):
        """Run and saved whenever the day advances, before anything else."""
        new = self.candidate()
        new.today = max(self.today, today)
        new.skipped = {k: v for k, v in self.skipped.items() if new.today < v[1] + KEY_DAYS}
        new.closed = {k: v for k, v in self.closed.items() if new.today < v[1] + KEY_DAYS}
        return new

    def send(self, plaintext, rnd, trace=None):
        """Returns the new state and the envelope, which must be saved together."""
        trace = {} if trace is None else trace
        new = self.candidate()
        if new.send_chain is None:
            new.open_step(rnd, trace)
        if new.sent == new.limits.chain:
            raise AwaitingReply
        s, n = new.send_step, new.sent
        new.send_chain, mk = chain_step(new.send_chain)
        new.sent += 1
        trace["CK_next"] = new.send_chain
        new.last_envelope = seal(new.th, mk, s, new.pn, n, rnd(f"step{s}.msg{n}.rnd"),
                                 public(new.R_private), new.kem, plaintext, trace)
        if s == n == 0:
            new.first_envelope = new.last_envelope
        return new, new.last_envelope

    def deposit_again(self):
        """The new state and the last envelope, or None in its place if today's turn is used."""
        new = self.candidate()
        if self.deposited_again >= self.today:
            return new, None
        new.deposited_again = self.today
        return new, self.last_envelope

    def open_step(self, rnd, trace):
        s = self.send_step + 2
        self.R_private = rnd(f"step{s}.R.private")
        if self.parity == 1:
            self.seed = rnd(f"step{s}.d") + rnd(f"step{s}.z")
            self.seed_day = self.today
            ss, kem = b"", kem_public(self.seed)
        else:
            ss, kem = encapsulate(self.peer_ek, rnd(f"step{s}.m"))
            self.recovery_day = self.today
        self.kem = kem + bytes(64)
        self.start_sending(s, dh(self.R_private, self.peer_R), ss, trace)

    def start_sending(self, s, secret, ss, trace):
        self.root, self.send_chain = root_step(
            self.root, self.th, s, secret, ss, public(self.R_private), self.peer_R, self.kem, trace)
        self.send_step, self.pn, self.sent, self.owes_reply = s, self.sent, 0, False

    def receive(self, raw, trace=None):
        """Returns the new state and the plaintext, or raises Refused."""
        trace = {} if trace is None else trace
        envelope = Envelope(raw)
        envelope.check(1 - self.parity, self.limits)
        new = self.candidate()
        step, n, r = envelope.step, envelope.n, new.recv_step
        if step == r:
            need(envelope.digest == new.digest, "digest of the step")
        if step < r:
            need(step in new.closed, "closed step not listed")
            need(envelope.digest == new.closed[step][0], "digest of the closed step")
        if step < r or (step == r and n < new.position):
            mk, _ = new.skipped.pop((step, n), (None, 0))
            need(mk, "no stored key", DUPLICATE)
            return new, envelope.open(new.th, mk, trace)
        if step != r:
            need(step == r + 2, "step out of reach")
            need(new.send_step == r + 1 and new.R_private, "we have not opened the step before")
            need(envelope.pn >= new.position, "pn below the position")
            new.skip(envelope.pn)
            if r >= 0:
                new.closed[r] = (new.digest, new.today)
            new.follow_step(envelope, trace)
        new.skip(n)
        new.recv_chain, mk = chain_step(new.recv_chain)
        new.position += 1
        plaintext = envelope.open(new.th, mk, trace)
        if step != r and new.peer_ek:
            check_ek(new.peer_ek)
        for lowest in sorted(new.skipped)[:-new.limits.stored]:
            del new.skipped[lowest]
        if n == new.limits.chain - 1 and new.send_chain is None:
            new.owes_reply = True
        for lowest in sorted(new.closed)[:-new.limits.closed]:
            del new.closed[lowest]
        return new, plaintext

    def skip(self, target):
        """Derives the keys up to `target`, excluded, and stores the last ones."""
        while self.position < target:
            self.recv_chain, mk = chain_step(self.recv_chain)
            if self.position >= target - self.limits.window:
                self.skipped[self.recv_step, self.position] = (mk, self.today)
            self.position += 1

    def follow_step(self, envelope, trace):
        s, kem, ss = envelope.step, envelope.kem, b""
        if s % 2 == 0:
            self.recovery_day = self.seed_day
            if s >= 2:
                ss = decapsulate(self.seed, kem[:CT])
        self.root, self.recv_chain = root_step(
            self.root, self.th, s, dh(self.R_private, envelope.R), ss,
            envelope.R, public(self.R_private), kem, trace)
        self.recv_step, self.position, self.digest, self.peer_R = s, 0, envelope.digest, envelope.R
        self.peer_ek = kem[:EK] if s % 2 else None
        self.send_chain = self.R_private = self.seed = self.last_envelope = self.first_envelope = None  # "to be opened"


def reply_due(session, raw, outcome):
    """§7, "Reply due": `session` is the state after the envelope, which a refusal does not change."""
    envelope = Envelope(raw)
    at_cap = envelope.step == session.recv_step and envelope.n == session.limits.chain - 1
    if session.owes_reply or (outcome == ACCEPTED and at_cap):
        return SEND_REPLY
    if outcome == DUPLICATE and envelope.step == session.recv_step and session.send_chain is not None:
        return DEPOSIT_AGAIN
    return NOT_DUE


# The two ends of the handshake, §3.

@dataclass
class Invitation:
    oob_secret: bytes
    auth_hash: bytes
    IK_private: bytes
    PK_private: bytes
    seed: bytes
    made: int
    limits: Limits = Limits()

    def __post_init__(self):
        self.block = VERSION + public(self.IK_private) + public(self.PK_private) + kem_public(self.seed)
        assert len(self.block) == BLOCK

    def receive(self, raw, today, trace=None):
        """The first message at Alice. A returned session means: delete this invitation."""
        trace = {} if trace is None else trace
        envelope = Envelope(raw)
        envelope.check(0, self.limits)
        need(envelope.step == 0, "only step 0 opens a session")
        IK_B, EK_B, ct = envelope.kem[:32], envelope.kem[32:64], envelope.kem[64:]
        th, root, _ = handshake(
            self.oob_secret, self.auth_hash, self.block, envelope.kem,
            dh(self.PK_private, IK_B), dh(self.IK_private, EK_B), dh(self.PK_private, EK_B),
            decapsulate(self.seed, ct), trace)
        # PK_A plays R_{-1}: a step -1 that we opened and in which we sent nothing.
        candidate = Session(
            parity=1, th=th, root=root, today=today, recovery_day=self.made,
            send_step=-1, send_chain=None, sent=0, pn=0, R_private=self.PK_private, kem=b"", seed=None,
            seed_day=self.made, last_envelope=None, first_envelope=None,
            recv_step=-2, recv_chain=None, position=0, digest=b"", peer_R=b"", peer_ek=None, limits=self.limits)
        return candidate.receive(raw, trace)


def reply(oob_secret, auth_hash, block, today, rnd, trace=None, limits=Limits()):
    """Bruno's session, with step 0 opened and nothing sent."""
    trace = {} if trace is None else trace
    need(len(block) == BLOCK and block[:4] == VERSION, "block")
    IK_A, PK_A, ek_A = block[4:36], block[36:68], block[68:]
    IK, EK = rnd("IK_B.private"), rnd("EK_B.private")
    ss_0, ct_0 = encapsulate(ek_A, rnd("step0.m"))
    kem = public(IK) + public(EK) + ct_0
    assert len(kem) == KEM
    th, root, _ = handshake(oob_secret, auth_hash, block, kem, dh(IK, PK_A), dh(EK, IK_A), dh(EK, PK_A), ss_0, trace)
    new = Session(
        parity=0, th=th, root=root, today=today, recovery_day=today,
        send_step=-2, send_chain=None, sent=0, pn=0, R_private=rnd("step0.R.private"), kem=kem, seed=None,
        seed_day=0, last_envelope=None, first_envelope=None,
        recv_step=-1, recv_chain=None, position=0, digest=b"", peer_R=PK_A, peer_ek=None, limits=limits)
    trace["step0"] = {}
    new.start_sending(0, dh(new.R_private, PK_A), b"", trace["step0"])
    return new


# The vectors.

def pattern(step, n):
    return bytes((7 * i + 31 * step + n + 3) % 251 for i in range(PLAINTEXT))


ROOT = ("dh", "ss", "root_prk", "RK", "CK_0")
SEND, RECEIVE = 0, 1
SCRIPT = [  # event, step, messages, day
    (SEND, 0, (0, 1, 2), 100), (RECEIVE, 0, (0, 2), 101),
    (SEND, 1, (0, 1), 101), (RECEIVE, 1, (1, 0), 102),
    (SEND, 2, (0, 1, 2), 103), (RECEIVE, 2, (0,), 104), (RECEIVE, 0, (1,), 104), (RECEIVE, 2, (1,), 105),
    (SEND, 3, (0, 1), 105), (RECEIVE, 3, (0, 1), 106),
    (SEND, 4, (0, 1), 106), (RECEIVE, 4, (0,), 107), (RECEIVE, 2, (2,), 107), (RECEIVE, 4, (1,), 107),
    (SEND, 5, (0, 1), 108), (RECEIVE, 5, (0, 1), 109),
]


def forge(chain, th, step, pn, n, R, kem):
    """A valid tag on whatever fields we like and c = 0: the work of a peer who holds every key."""
    for _ in range(n + 1):
        chain, mk = chain_step(chain)
    fresh = sha256(b"forged")
    _, km = message_keys(mk, fresh, {})
    return tagged(th, km, step, pn, n, fresh, R, kem, bytes(PLAINTEXT))


def forge_step(sender, R, kem, secret, ss=b"", pn=None, n=0):
    """Message n of the step that `sender` has yet to open, with a ratchet key and kem of our choice."""
    s = sender.send_step + 2
    _, chain = root_step(sender.root, sender.th, s, secret, ss, R, sender.peer_R, kem, {})
    return forge(chain, sender.th, s, sender.sent if pn is None else pn, n, R, kem)


def not_canonical(ek):
    """The first coefficient becomes q."""
    return bytes([3329 & 255, ek[1] & 0xF0 | 3329 >> 8]) + ek[2:]


def on_day(party, day):
    return party if isinstance(party, Invitation) else party.new_day(day)


def deliver(party, raw, day, trace=None):
    if isinstance(party, Invitation):
        return party.receive(raw, day, trace)
    return party.new_day(day).receive(raw, trace)


def attempt(party, raw, day):
    """The outcome, the state after it and the plaintext."""
    party = on_day(party, day)
    try:
        return ACCEPTED, *deliver(party, raw, day)
    except Refused as refusal:
        return refusal.kind, party, None


def conversation():
    values = {}

    def rnd(name):
        values[name] = sha256(name.encode("ascii"))
        return values[name]

    values["script"] = b"".join(bytes([event, s, n, day]) for event, s, ns, day in SCRIPT for n in ns)
    invitation = Invitation(rnd("oob_secret"), rnd("auth_hash"), rnd("IK_A.private"), rnd("PK_A.private"),
                            rnd("ek_A.d") + rnd("ek_A.z"), made=99)
    block = invitation.block
    values |= {"block_sha256": sha256(block)}
    start = {}
    parties = [reply(invitation.oob_secret, invitation.auth_hash, block, 100, rnd, start), invitation]
    roots = {0: start.pop("step0")}
    values |= {k: v for k, v in start.items() if k != "hs"}

    envelopes, sent, moments = {}, {}, [list(parties)]
    for event, s, ns, day in SCRIPT:
        for n in ns:
            name, trace, who = f"step{s}.msg{n}", {}, (s + event) % 2
            if event == SEND:
                parties[who], raw = parties[who].new_day(day).send(pattern(s, n), rnd, trace)
                if n == 0:
                    root = roots.setdefault(s, {k: trace[k] for k in ROOT if k in trace})
                    values |= {f"step{s}.R.public": raw[48:80]}
                    values |= {f"step{s}.{k}": v for k, v in root.items() if k != "root_prk"}
                    values |= {f"step{s}.kem_sha256": sha256(raw[80:1712])}
                chain = {k: trace[k] for k in ("mk", "fresh", "ke", "km")}
                values |= {f"{name}.pn": raw[8:12], f"{name}.mk": chain["mk"], f"{name}.fresh": chain["fresh"],
                           f"{name}.envelope_sha256": sha256(raw)}
                envelopes[s, n], sent[s, n] = raw, chain
            else:
                parties[who], plaintext = deliver(parties[who], envelopes[s, n], day, trace)
                assert plaintext == pattern(s, n)
                assert all(trace[k] == v for k, v in sent[s, n].items())
                if "CK_0" in trace:  # both ends went through the same root step, and handshake
                    assert all(trace[k] == v for k, v in roots[s].items())
                    assert s or all(trace[k] == v for k, v in start.items())
            moments.append(list(parties))
    bruno, alice = parties
    assert not alice.skipped and not bruno.skipped
    values |= {"alice.recovery_day": u32(alice.recovery_day), "bruno.recovery_day": u32(bruno.recovery_day)}
    return values, samples(values, envelopes, moments)


def samples(values, envelopes, moments):
    """Returns (comment, fields) pairs and checks each outcome against the state machine."""
    th, secrets = values["th"], {s: values[f"step{s}.dh"] for s in (2, 3)}
    chains = {s: values[f"step{s}.CK_0"] for s in (0, 2)}
    R = {s: values[f"step{s}.R.public"] for s in (0, 2, 3)}
    kem = {s: envelopes[s, 0][80:1712] for s in range(6)}
    invitation, bruno, alice = moments[0][1], moments[9][0], moments[14][1]  # each about to open a step
    ss = values["step2.ss"]
    zero = [forge(chains[0], th, 0, 0, n, R[0], kem[0]) for n in (1999, 1487, 1486, 2000)]
    stranger = reply(invitation.oob_secret, invitation.auth_hash, invitation.block, 100, labels("stranger"))
    foreign = forge(stranger.send_chain, stranger.th, 0, 0, 0, public(stranger.R_private), stranger.kem)
    A, B = 1, 0
    table = [  # events first, receiver, sample first, day, outcome, reply due, envelope or (step, n), comment
        (3, A, None, 101, ACCEPTED, NOT_DUE, (0, 2), "the first message Alice sees"),
        (3, A, None, 101, DIVERGED, NOT_DUE, forge(chains[0], th, 0, 1, 0, R[0], kem[0]), "pn = 1 in step 0"),
        (5, A, None, 101, DUPLICATE, NOT_DUE, (0, 0), "again, before Alice has opened step 1"),
        (7, A, None, 101, DUPLICATE, DEPOSIT_AGAIN, (0, 0), "again, after Alice has opened step 1"),
        (5, A, None, 116, ACCEPTED, NOT_DUE, (0, 1), "key stored 15 days before"),
        (5, A, None, 117, DUPLICATE, NOT_DUE, (0, 1), "key stored 16 days before"),
        (5, A, None, 101, DIVERGED, NOT_DUE, foreign, "another replier with the same invitation"),
        (13, A, None, 119, DUPLICATE, NOT_DUE, (0, 0), "step 0 closed 15 days before"),
        (13, A, None, 120, DIVERGED, NOT_DUE, (0, 0), "step 0 closed 16 days before: no longer listed"),
        (13, A, None, 104, DIVERGED, NOT_DUE, foreign, "a fork of step 0, closed"),
        (5, A, None, 101, DIVERGED, NOT_DUE, (2, 0), "before Alice has opened step 1"),
        (5, A, None, 101, DIVERGED, NOT_DUE, zero[3], "n = 2000"),
        (5, A, None, 101, ACCEPTED, SEND_REPLY, zero[0], "n = 1999: skips 1996 positions, stores 1487 to 1998"),
        (5, A, 12, 101, ACCEPTED, SEND_REPLY, zero[1], "n = 1487, the lowest of the window"),
        (5, A, 12, 101, DUPLICATE, SEND_REPLY, zero[2], "n = 1486, just below the window"),
        (12, A, None, 104, DIVERGED, NOT_DUE, forge(chains[2], th, 2, 2, 0, R[2], kem[2]), "pn below the position"),
        (12, A, None, 104, DIVERGED, NOT_DUE, forge_step(bruno, R[2], kem[2][:-1] + b"\1", secrets[2], ss),
         "padding of kem"),
        (12, A, None, 104, DIVERGED, NOT_DUE, forge_step(bruno, bytes(32), kem[2], bytes(32), ss), "R_2 = 0"),
        (17, B, None, 106, DIVERGED, NOT_DUE, forge_step(alice, R[3], not_canonical(kem[3]), secrets[3]),
         "first coefficient of ek_3 is 3329"),
        (17, A, None, 105, DUPLICATE, NOT_DUE, (0, 0), "a closed step, while Alice has step 3 open"),
    ]
    out, raws = [], []
    for at, who, after, day, outcome, due, message, comment in table:
        raw = envelopes[message] if isinstance(message, tuple) else message
        raws.append(raw)
        party = moments[at][who]
        if after is not None:
            party, _ = deliver(party, raws[after], day)
        got, party, plaintext = attempt(party, raw, day)
        assert got == outcome, comment
        assert isinstance(party, Invitation) or reply_due(party, raw, got) == due, comment
        fields = {"at": bytes([at]), "receiver": bytes([who]), "after": bytes([0xFF if after is None else after]),
                  "day": u32(day), "outcome": bytes([outcome]), "reply_due": bytes([due])}
        if isinstance(message, tuple):
            fields |= {"message": bytes(message)}
            comment = f"step{message[0]}.msg{message[1]}: {comment}"
        else:
            fields |= {"start": raw[:80], "tag": raw[SIGNED:]}
            fields |= {"kem": raw[80:1712]} if raw[80:1712] != kem[raw[7]] else {}
            fields |= {"plaintext_sha256": sha256(plaintext)} if plaintext else {}
            comment = f"forged: {comment}"
        out.append((comment, fields))
    return out


def render(values, examples):
    lines = ["# E2E session, design v3.1: a scripted conversation, steps 0 to 5, then single samples",
             "# Written by generate_session.py, which documents the format. Do not edit."]
    lines += [f"{k} = {v.hex()}" for k, v in values.items()]
    for i, (comment, fields) in enumerate(examples):
        lines += [f"# {comment}"] + [f"sample{i}.{k} = {v.hex()}" for k, v in fields.items()]
    return "\n".join(lines) + "\n"


# The checks.

def labels(prefix):
    return lambda name: sha256(f"{prefix}.{name}".encode("ascii"))


def pair(name, limits=Limits()):
    rnd = labels(name)
    invitation = Invitation(rnd("oob_secret"), rnd("auth_hash"), rnd("IK_A.private"), rnd("PK_A.private"),
                            rnd("ek_A.d") + rnd("ek_A.z"), 0, limits)
    return invitation, reply(invitation.oob_secret, invitation.auth_hash, invitation.block, 0, rnd, limits=limits), rnd


def opened(name):
    """Alice has received step 0 and sent in step 1; Bruno has received it and is "to be opened"."""
    alice, bruno, rnd = pair(name)
    bruno, raw = bruno.send(pattern(0, 0), rnd)
    alice, _ = alice.receive(raw, 0)
    alice, raw = alice.send(pattern(1, 0), rnd)
    bruno, _ = bruno.receive(raw)
    return alice, bruno, rnd


def fails(kind, call, *args):
    try:
        call(*args)
    except kind:
        return
    raise AssertionError(f"no {kind.__name__}")


def refused(party, raw, why=None, free=False, kind=None):
    before, cost = copy.deepcopy(party), COST.copy()
    try:
        deliver(party, raw, 0)
    except Refused as refusal:
        assert party == before, "a refusal changed the state"
        assert why is None or str(refusal) == why, f"expected {why!r}, got {str(refusal)!r}"
        assert kind is None or refusal.kind == kind
        assert (refusal.kind == DUPLICATE) == (str(refusal) == "no stored key")
        assert not free or COST == cost, "a derivation before the refusal"
        return
    raise AssertionError(f"accepted, expected a refusal: {why}")


def duplicate(party, raw):
    refused(party, raw, "no stored key", free=True, kind=DUPLICATE)


def talk(sender, receiver, rnd):
    """One new message, sent and opened."""
    sender, raw = sender.send(bytes(PLAINTEXT), rnd)
    receiver, plaintext = receiver.receive(raw)
    assert plaintext == bytes(PLAINTEXT)
    return sender, receiver


def low_order_points():
    p = 2**255 - 19
    eight = int("00b8495f16056286fdb1329ceb8d09da6ac49ff1fae35616aeb8413b7c7aebe0", 16)
    other = int("57119fd0dd4e22d8868e1c58c45c44045bef839c55b1d0b1248c50a3bc959c5f", 16)
    points = [n.to_bytes(32, "little") for n in (0, 1, p - 1, p, p + 1, eight, other)]
    return points + [q[:31] + bytes([q[31] | 0x80]) for q in points]


def check_file():
    with open(FILE, encoding="ascii") as source:
        assert source.read() == render(*conversation()), f"{FILE} is not what this script writes"


def check_order_and_duplicates():
    alice, bruno, rnd = pair("order")
    raws = []
    for n in range(4):
        bruno, raw = bruno.send(pattern(0, n), rnd)
        assert len(raw) == ENVELOPE
        raws.append(raw)
    for n in (3, 1, 0, 2):
        alice, plaintext = deliver(alice, raws[n], 0)
        assert plaintext == pattern(0, n)
        duplicate(alice, raws[n])
    for raw in raws:
        duplicate(alice, raw)


def check_loss():
    """Eight steps of six messages; one of each step arrives, a different one each time."""
    alice, bruno, rnd = pair("loss")
    parties = [bruno, alice]
    for s in range(8):
        raws = []
        for n in range(6):
            parties[s % 2], raw = parties[s % 2].send(pattern(s, n), rnd)
            raws.append(raw)
        n = (5 * s + 2) % 6
        parties[1 - s % 2], plaintext = deliver(parties[1 - s % 2], raws[n], 0)
        assert plaintext == pattern(s, n)


def check_bit_flips():
    """The first message at Alice, a stored key, the current step, a new step of each parity."""
    invitation, bruno, rnd = pair("flip")
    raws = []
    for n in range(3):
        bruno, raw = bruno.send(pattern(0, n), rnd)
        raws.append(raw)
    alice, _ = invitation.receive(raws[1], 0)
    cases = [(invitation, raws[1]), (alice, raws[0]), (alice, raws[2])]
    alice, raw = alice.send(pattern(1, 0), rnd)
    cases.append((bruno, raw))
    bruno, _ = bruno.receive(raw)
    bruno, raw = bruno.send(pattern(2, 0), rnd)
    cases.append((alice, raw))
    pick, flips = random.Random(1), 0
    fields = [(16, 48), (48, 80), (80, 1648), (1648, 1712), (1712, 5808), (5808, 5840)]
    offsets = list(range(16)) + [80 + 31, 80 + 32, 80 + 63, 80 + 64]
    for start, end in fields:
        offsets += [start, end - 1] + pick.sample(range(start, end), 4)
    for party, raw in cases:
        for offset in offsets:
            for bit in range(8):
                changed = bytearray(raw)
                changed[offset] ^= 1 << bit
                refused(party, bytes(changed))
                flips += 1
        for wrong in (raw[:-1], raw + b"\0", b""):
            refused(party, wrong, free=True, kind=DIVERGED)
        deliver(party, raw, 0)
    return f"{flips} flips"


def check_limits():
    invitation, bruno, rnd = pair("limit")
    first = bruno
    for n in range(2000):
        bruno, raw = bruno.send(pattern(0, n), rnd)
    fails(AwaitingReply, bruno.send, pattern(0, 0), rnd)
    assert bruno.last_envelope == raw
    alice, plaintext = invitation.receive(raw, 0)
    assert plaintext == pattern(0, 1999)
    assert sorted(alice.skipped) == [(0, n) for n in range(1487, 1999)]
    over = forge(first.send_chain, first.th, 0, 0, 2000, public(first.R_private), first.kem)
    for party in (invitation, alice):
        refused(party, over, "n or pn over the limit", free=True)

    # Claim 4 at its worst: a chain exists only after a message, so 1999 steps here and 2000 in the new one.
    alice, bruno, rnd = opened("cost")
    x = rnd("x")
    secret, (ss, ct) = dh(x, bruno.peer_R), encapsulate(bruno.peer_ek, rnd("m"))
    R, kem = public(x), ct + bytes(64)
    raw = forge_step(bruno, R, kem, secret, ss, pn=2000, n=1999)
    COST.clear()
    after, _ = alice.receive(raw)
    assert COST == {"root": 1, "chain": 3999}
    assert sorted(after.skipped) == [(s, n) for s, end in ((0, 2000), (2, 1999)) for n in range(end - 512, end)]
    refused(alice, forge_step(bruno, R, kem, secret, ss, pn=0), "pn below the position", free=True)
    refused(alice, forge_step(bruno, R, kem, secret, ss, pn=2001), "n or pn over the limit", free=True)
    refused(alice, forge_step(bruno, R, kem[:-1] + b"\1", secret, ss), "padding of kem", free=True)


def check_stored_total():
    """Gaps of 512 keys in five steps: the fifth pushes out the lowest (step, n)."""
    alice, bruno, rnd = pair("stored")
    for turn in range(5):
        for _ in range(513):
            bruno, raw = bruno.send(bytes(PLAINTEXT), rnd)
        alice, _ = deliver(alice, raw, 0)
        assert len(alice.skipped) == min(512 * (turn + 1), 2048)
        alice, bruno = talk(alice, bruno, rnd)
    assert min(alice.skipped) == (2, 0) and max(alice.skipped) == (8, 511)


def check_step_order():
    """Step r+2 only after our r+1; no jump, no wrong parity, no second first message."""
    invitation, bruno, rnd = pair("steps")
    bruno, held = bruno.send(pattern(0, 0), rnd)
    kem_0 = bruno.kem
    bruno, zero = bruno.send(pattern(0, 1), rnd)
    alice, _ = invitation.receive(zero, 0)
    ahead, raw = alice.send(pattern(1, 0), rnd)
    bruno, _ = bruno.receive(raw)
    bruno, two = bruno.send(pattern(2, 0), rnd)
    refused(alice, two, "we have not opened the step before", free=True)
    refused(invitation, two, "only step 0 opens a session", free=True)
    refused(ahead, two[:4] + u32(4) + two[8:], "step out of reach", free=True)
    refused(ahead, raw, "parity", free=True)
    ahead, _ = ahead.receive(two)
    stranger = reply(invitation.oob_secret, invitation.auth_hash, invitation.block, 0, labels("stranger"))
    _, other = stranger.send(pattern(0, 0), labels("stranger"))
    refused(alice, other, "digest of the step", free=True)
    # A valid tag under a stored key, on another kem: not the step that was closed.
    changed = seal(ahead.th, ahead.skipped[0, 0][0], 0, 0, 0, bytes(32), held[48:80],
                   kem_0[:-1] + bytes([kem_0[-1] ^ 1]), pattern(0, 0), {})
    for raw in (other, changed):
        refused(ahead, raw, "digest of the closed step", free=True)
    ahead, _ = ahead.receive(held)
    duplicate(ahead, held)


def check_invalid_ek():
    alice, bruno, rnd = opened("ek")
    alice, bruno = talk(bruno, alice, rnd)[::-1]
    x, good = rnd("x"), kem_public(rnd("d") + rnd("z"))
    secret = dh(x, alice.peer_R)
    bruno.receive(forge_step(alice, public(x), good + bytes(64), secret))
    for first in (3329, 4095):
        for at in (0, 1533):  # in the first three bytes of the vector, then in the last three
            ek = good[:at] + bytes([first & 255, first >> 8, 0]) + good[at + 3:]
            refused(bruno, forge_step(alice, public(x), ek + bytes(64), secret), "invalid ek")
            fails(Refused, reply, bytes(32), bytes(32), VERSION + public(x) * 2 + ek, 0, rnd)


def check_block_header():
    invitation, _, rnd = pair("block")
    for i in range(4):
        for bit in range(8):
            block = bytearray(invitation.block)
            block[i] ^= 1 << bit
            fails(Refused, reply, bytes(32), bytes(32), bytes(block), 0, rnd)
    for block in (invitation.block[:-1], invitation.block + b"\0"):
        fails(Refused, reply, bytes(32), bytes(32), block, 0, rnd)


def check_low_order():
    """The forger knows that the DH is zero, so the tag is valid: only the explicit check refuses."""
    invitation, _, rnd = pair("low")
    alice, bruno, more = opened("low2")
    ss, ct = encapsulate(bruno.peer_ek, rnd("m"))
    zero, why = bytes(32), "all-zero X25519 result"
    IK, PK, ek = invitation.block[4:36], invitation.block[36:68], invitation.block[68:]
    e, x = rnd("e"), rnd("x")
    ss_0, ct_0 = encapsulate(ek, rnd("m0"))

    def first(IK_B, EK_B, dhs, R, secret):
        kem = IK_B + EK_B + ct_0
        th, root, _ = handshake(invitation.oob_secret, invitation.auth_hash, invitation.block, kem, *dhs, ss_0, {})
        _, chain = root_step(root, th, 0, secret, b"", R, PK, kem, {})
        return forge(chain, th, 0, 0, 0, R, kem)

    E = public(e)
    honest = (dh(e, PK), dh(e, IK), dh(e, PK))
    invitation.receive(first(E, E, honest, public(x), dh(x, PK)), 0)
    for point in low_order_points():
        refused(alice, forge_step(bruno, point, ct + bytes(64), zero, ss), why)
        refused(invitation, first(point, E, (zero,) + honest[1:], public(x), dh(x, PK)), why)
        refused(invitation, first(E, point, (honest[0], zero, zero), public(x), dh(x, PK)), why)
        refused(invitation, first(E, E, honest, point, zero), why)
        for block in (VERSION + point + PK + ek, VERSION + IK + point + ek):
            fails(Refused, reply, bytes(32), bytes(32), block, 0, rnd)


def check_new_day():
    invitation, bruno, rnd = pair("day")
    raws = []
    for n in range(4):
        bruno, raw = bruno.send(pattern(0, n), rnd)
        raws.append(raw)
    alice, _ = invitation.receive(raws[3], 10)
    alice = alice.new_day(25)
    assert len(alice.skipped) == 3
    alice, _ = alice.new_day(3).receive(raws[0])  # the day never goes back
    assert alice.today == 25 and len(alice.skipped) == 2
    alice = alice.new_day(26)                     # without any message
    assert not alice.skipped
    duplicate(alice, raws[1])


def check_repeated_rnd():
    """Two copies of a state and the same `rnd`: only the same message gives the same bytes."""
    _, bruno, _ = pair("clone")
    stuck = lambda name: bytes(32)
    traces = [{}, {}, {}]
    raws = [bruno.send(pattern(0, n), stuck, trace)[1] for n, trace in zip((0, 0, 1), traces)]
    assert raws[0] == raws[1]
    assert all(traces[0][k] != traces[2][k] for k in ("fresh", "ke", "km")) and traces[0]["mk"] == traces[2]["mk"]


def check_one_way_loss():
    """2000 lost messages in a step, for each kind of step; the last one, deposited again, opens it."""
    def exhaust(party):
        for _ in range(2000):
            party, _ = party.send(bytes(PLAINTEXT), rnd)
        fails(AwaitingReply, party.send, bytes(PLAINTEXT), rnd)
        return party.new_day(party.today + 100)

    invitation, bruno, rnd = pair("one-way 0")
    bruno = exhaust(bruno)
    for raw in (bruno.first_envelope, bruno.last_envelope):     # in `inv/B`, or in the flow
        alice, _ = invitation.receive(raw, 100)
        duplicate(alice, raw)
    alice, _ = invitation.receive(bruno.first_envelope, 100)
    alice, _ = alice.receive(bruno.last_envelope)
    alice, after = talk(alice, bruno, rnd)
    assert after.last_envelope is None and after.first_envelope is None
    after, _ = talk(after, alice, rnd)
    assert after.last_envelope and after.first_envelope is None     # only step 0 keeps its first

    alice, bruno, rnd = opened("one-way 1 and 2")
    bruno = exhaust(bruno)                              # step 2, never seen by Alice
    for _ in range(5):
        alice, bruno = talk(alice, bruno, rnd)          # step 1 still arrives, and does not unblock him
    fails(AwaitingReply, bruno.send, bytes(PLAINTEXT), rnd)
    alone = alice
    for _ in range(1994):
        alone, _ = alone.send(bytes(PLAINTEXT), rnd)    # then Alice reaches the cap too, unheard
    fails(AwaitingReply, alone.send, bytes(PLAINTEXT), rnd)
    bruno, _ = bruno.receive(alone.last_envelope)       # the end of step 1: received, but no new step
    fails(AwaitingReply, bruno.send, bytes(PLAINTEXT), rnd)
    alone, _ = alone.receive(bruno.last_envelope)
    alone, bruno = talk(alone, bruno, rnd)              # step 3
    talk(bruno, alone, rnd)


def check_reply_lost():
    """Bruno at the cap, Alice's only reply lost: the envelopes they already have are enough."""
    alice, bruno, rnd = opened("reply lost")
    for _ in range(2000):
        bruno, _ = bruno.send(bytes(PLAINTEXT), rnd)
    raw = bruno.last_envelope
    got, alice, _ = attempt(alice, raw, 1)
    assert got == ACCEPTED and reply_due(alice, raw, got) == SEND_REPLY
    for day in (2, 3):                                  # a crash before she writes: the state still asks
        got, alice, _ = attempt(alice, raw, day)
        assert got == DUPLICATE and reply_due(alice, raw, got) == SEND_REPLY and alice.owes_reply
    alice, _ = alice.send(bytes(PLAINTEXT), rnd)        # confirmations only, and lost
    assert not alice.owes_reply
    for day in range(4, 40):
        got, alice, _ = attempt(alice, raw, day)
        assert got == DUPLICATE and reply_due(alice, raw, got) == DEPOSIT_AGAIN
        alice, again = alice.deposit_again()
        assert again == alice.last_envelope and alice.deposit_again()[1] is None
        fails(AwaitingReply, bruno.send, bytes(PLAINTEXT), rnd)
    bruno, _ = bruno.receive(again)
    talk(bruno, alice, rnd)

    # n = 1999 of a closed step, under its stored key, asks for nothing: the peer has moved on.
    alice, bruno, rnd = pair("old cap", Limits(chain=2))
    bruno, _ = bruno.send(bytes(PLAINTEXT), rnd)
    bruno, last = bruno.send(bytes(PLAINTEXT), rnd)
    alice, _ = alice.receive(bruno.first_envelope, 0)
    alice, bruno = talk(alice, bruno, rnd)
    bruno, alice = talk(bruno, alice, rnd)
    got, alice, _ = attempt(alice, last, 0)
    assert got == ACCEPTED and reply_due(alice, last, got) == NOT_DUE and not alice.owes_reply


def check_fork():
    """A copy of either side opens its own step s while the original is two steps ahead."""
    for forked in (0, 1):
        invitation, bruno, rnd = pair(f"fork {forked}")
        bruno, raw = bruno.send(bytes(PLAINTEXT), rnd)
        alice, _ = invitation.receive(raw, 0)
        parties = [bruno, alice]
        copies = {}
        for s in range(1, 7):
            copies[s] = parties[s % 2]
            parties[s % 2], parties[1 - s % 2] = talk(parties[s % 2], parties[1 - s % 2], rnd)
        s = 2 if forked == 0 else 1
        reader = parties[1 - forked]
        assert reader.recv_step >= s + 2
        _, raw = copies[s].send(bytes(PLAINTEXT), labels("the copy"))
        refused(reader, raw, "digest of the closed step", free=True, kind=DIVERGED)
        _, raw = copies[s].send(bytes(PLAINTEXT), rnd)              # the original's own envelope
        duplicate(reader, raw)
        reader = reader.new_day(16)
        assert not reader.closed
        refused(reader, raw, "closed step not listed", free=True, kind=DIVERGED)


def check_closed_total():
    alice, bruno, rnd = opened("closed")
    alice.closed = {step: (bytes(32), 0) for step in range(-2048, 0, 2)}
    bruno, raw = bruno.send(bytes(PLAINTEXT), rnd)
    alice, _ = alice.receive(raw)
    assert len(alice.closed) == 1024 and min(alice.closed) == -2046 and max(alice.closed) == 0


def check_long_absence():
    """32 messages a day to somebody away, a mailbox that keeps them 15 days, then everything still there."""
    opened_blobs = 0
    for absent in (5, 40, 62, 63, 70, 77, 78, 79, 200):
        for sender_is_alice in (False, True):
            alice, bruno, rnd = opened(f"absence {absent}")
            if sender_is_alice:
                bruno, alice = talk(bruno, alice, rnd)
            sender, away = (alice, bruno) if sender_is_alice else (bruno, alice)
            mailbox = []
            for day in range(absent + 1):
                sender = sender.new_day(day)
                try:
                    for _ in range(32):
                        sender, raw = sender.send(bytes(PLAINTEXT), rnd)
                        mailbox.append((day, raw))
                except AwaitingReply:
                    mailbox.append((day, sender.last_envelope))
            alive = [raw for day, raw in mailbox if absent < day + 15]
            random.Random(absent).shuffle(alive)
            if absent % 2:
                alive.sort(key=lambda raw: raw[12:16], reverse=True)  # the worst order for the window
            away, seen = away.new_day(absent), set()
            for raw in alive:
                if raw in seen:
                    duplicate(away, raw)
                else:
                    away, _ = away.receive(raw)       # nothing still in the mailbox is lost
                    seen.add(raw)
            assert seen
            opened_blobs += len(seen)
            away, sender = talk(away, sender, rnd)
            talk(sender, away, rnd)
    return f"{opened_blobs} blobs opened"


class Model:
    """What one receiver must accept, from the text and without any key."""

    def __init__(self, limits):
        self.limits, self.top, self.today, self.delivered, self.stored = limits, (-1, -1), 0, set(), {}
        self.closed = {}

    def new_day(self, today):
        self.today = max(self.today, today)
        self.stored = {m: d for m, d in self.stored.items() if self.today < d + KEY_DAYS}
        self.closed = {s: d for s, d in self.closed.items() if self.today < d + KEY_DAYS}

    def outcome(self, message):
        if message[0] < self.top[0] and message[0] not in self.closed:
            return DIVERGED
        return ACCEPTED if message > self.top or message in self.stored else DUPLICATE

    def deliver(self, message, pn):
        assert message not in self.delivered
        (step, n), (top_step, top_n), window = message, self.top, self.limits.window
        if message > self.top:
            spans = [(step, top_n + 1, n)] if step == top_step else [(top_step, top_n + 1, pn), (step, 0, n)]
            for s, start, end in spans:
                self.stored |= {(s, i): self.today for i in range(max(start, end - window), end)}
            if 0 <= top_step < step:
                self.closed[top_step] = self.today
            self.top = message
        self.stored.pop(message, None)
        self.delivered.add(message)
        for lowest in sorted(self.stored)[:-self.limits.stored]:
            del self.stored[lowest]


def random_run(seed, seen):
    pick = random.Random(seed)
    window = pick.choice((1, 2, 4, 9))
    limits = Limits(pick.choice((2, 3, 5, 8)), window, 2 * window + pick.choice((0, 1, 3)))
    invitation, bruno, rnd = pair(f"run{seed}", limits)
    parties, models = [bruno, invitation], [Model(limits), Model(limits)]
    sent, flying, today = ({}, {}), ([], []), 0

    def text(message):
        return sha256(f"{seed}.{message}".encode("ascii")) * 128

    def send(who):
        party = parties[who]
        if party is invitation:
            return
        message = (party.send_step + 2, 0) if party.send_chain is None else (party.send_step, party.sent)
        try:
            parties[who], raw = party.new_day(today).send(text(message), rnd)
            models[who].new_day(today)
            assert message not in sent[who]
            sent[who][message] = raw
        except AwaitingReply:
            assert party.sent == limits.chain
            again(who)
            return
        post(who, message)

    def post(who, message):
        # Close to midnight the slot is that of the next day: SW-023.
        flying[who].append((message, today + (pick.random() < 0.1)))

    def again(who):
        parties[who], raw = parties[who].new_day(today).deposit_again()
        models[who].new_day(today)
        if raw:
            message = (parties[who].send_step, parties[who].sent - 1)
            assert raw == sent[who][message]
            seen["last envelope again"] += 1
            post(who, message)

    def arrive(sender, message, slot_day=None):
        """Without a slot day it is an old blob that somebody shows again after its expiry."""
        who, raw = 1 - sender, sent[sender][message]
        parties[who] = on_day(parties[who], today)
        models[who].new_day(today)
        expected = models[who].outcome(message)
        if slot_day is not None and today >= slot_day + 15:
            seen["lost by expiry"] += 1
            return
        assert slot_day is None or expected != DIVERGED      # an honest run never diverges
        if expected == ACCEPTED:
            parties[who], plaintext = deliver(parties[who], raw, today)
            assert plaintext == text(message)
            models[who].deliver(message, int.from_bytes(raw[8:12], "big"))
        else:
            refused(parties[who], raw, free=True, kind=expected)
            if parties[who] is not invitation and reply_due(parties[who], raw, expected) == DEPOSIT_AGAIN:
                again(who)
        seen[("accepted", "duplicate", "old and diverged")[expected]] += 1
        if parties[who] is not invitation:
            assert {k: v[1] for k, v in parties[who].skipped.items()} == models[who].stored
            assert {k: v[1] for k, v in parties[who].closed.items()} == models[who].closed
        seen["highest step"] = max(seen["highest step"], message[0])

    late = pick.choice((0.05, 0.3))
    for _ in range(90):
        who, action = pick.randrange(2), pick.random()
        if action < 0.45:
            send(who)
        elif action < 0.91 and flying[who]:
            i = pick.randrange(len(flying[who])) if pick.random() < late else -1
            blob = flying[who][i]
            if pick.random() > 0.15:
                flying[who].remove(blob)             # otherwise a duplicate will come
            if pick.random() > 0.1:
                arrive(who, *blob)                   # otherwise it is lost, or late
        elif action > 0.95:
            today = max(0, today + pick.choice((-3, 1, 4, 9)))
    # Everything still flying is lost. Whatever happened, the session goes on: claim 5.
    for _ in range(4):
        today = max(today, *(model.today for model in models)) + 1
        for who in (0, 1):
            send(who)
            if flying[who]:
                arrive(who, *flying[who][-1])
    assert models[0].top[0] >= 3 and models[1].top[0] > 3
    # Then everything ever sent arrives, twice, in any order: first what is alive.
    for who in (0, 1):
        for blob in pick.sample(flying[who], len(flying[who])):
            arrive(who, *blob)
    for _ in range(2):
        rest = [(who, message) for who in (0, 1) for message in sent[who]]
        pick.shuffle(rest)
        for who, message in rest:
            arrive(who, message)
    assert parties[0].th == parties[1].th


def check_random_schedules(runs=400):
    seen = Counter()
    for seed in range(runs):
        random_run(seed, seen)
    assert all(seen[k] for k in ("accepted", "duplicate", "old and diverged", "lost by expiry", "last envelope again"))
    return f"{runs} runs, {dict(seen)}"


FILE = "session_v1.txt"
CHECKS = [check for name, check in list(globals().items()) if name.startswith("check_") and name != "check_ek"]

if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        for check in CHECKS:
            print(f"{check.__name__}: ok", check() or "", flush=True)
    else:
        content = render(*conversation())
        with open(FILE, "w", encoding="ascii", newline="\n") as out:
            out.write(content)
