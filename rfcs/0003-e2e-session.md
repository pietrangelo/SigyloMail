# RFC 0003: SigyloWire E2E session

| | |
|---|---|
| Status | Draft. The session is implemented in `sigylomail-client` and `sigylowire-crypto`, without an independent audit. Invitations, flows and the encrypted store do not exist yet |
| Date | 2026-12-29 |
| Scope | E2E handshake and ratchet between two contacts: keys, envelope, state, transitions, limits |
| Takes precedence | [RFC 0001](0001-sigylowire-v0.1.md) on the wire, the mailboxes and the invitation; this document on the handshake and the ratchet |

This document defines how two SigyloMail clients turn an invitation into a session, and how they encrypt every message afterwards. It follows the shape of the public specifications of Signal, [PQXDH] and [DOUBLERATCHET], and changes them where a mixnet with fixed-size blobs asks for something else.

**The ratchet is ours. It has not been audited, and it is not ready to protect real people.** The primitives come from libraries, but the composition is new. No published proof covers it. It requires a review by an external cryptographer before any real use. The questions for that review are in [§13](#13-questions-for-the-external-reviewer).

**MUST**, **MUST NOT** and **SHOULD** have the meaning given in RFC 2119 and RFC 8174. The requirements of this document are SW-110 to SW-129: each one has a test in [§15](#15-tests). The other `SW-nnn` requirements are in RFC 0001.

A Quint model of the state machine arrives in a separate change. It treats the cryptography as ideal: it concerns the transitions, not the key schedule.

## Contents

1. [Setting](#1-setting)
2. [Shape](#2-shape)
3. [Handshake](#3-handshake)
4. [Root step](#4-root-step)
5. [Chain and message keys](#5-chain-and-message-keys)
6. [Envelope](#6-envelope)
7. [State](#7-state)
8. [Sending](#8-sending)
9. [Receiving](#9-receiving)
10. [Skipped keys, new day, restore](#10-skipped-keys-new-day-restore)
11. [Claims](#11-claims)
12. [Known limits](#12-known-limits)
13. [Questions for the external reviewer](#13-questions-for-the-external-reviewer)
14. [Differences from the Signal specifications](#14-differences-from-the-signal-specifications)
15. [Tests](#15-tests)
16. [Libraries](#16-libraries)
17. [References](#17-references)

## 1. Setting

- There are two people: the **inviter** (Alice) and the **replier** (Bruno). An invitation serves for a single session.
- The secrets that the invitation carries out of band reach the handshake as one value of 32 bytes, `oob_secret`. It is `inv` for a remote invitation, and is derived from `inv` and `conf` for an in-person one (RFC 0001, §7.2).
- Alice publishes one public block per invitation, with the same bytes until expiry. Bruno authenticates it before use. How he does it is in RFC 0001, §7.2, which hands over `auth_hash` (32 bytes). It covers everything that Bruno has verified, block included.
- Every message travels in a blob with room for 6102 bytes, under the encryption layer of the slot (RFC 0001, §6.6). The mailbox therefore sees neither the header nor any counter of this document.
- `today` is the slot day of the last valid epoch document (SW-024), never the local clock. It never goes back.
- Messages can arrive late by hours or days, be lost, be duplicated or change order. Blobs live 15 days (SW-023). A flow carries at most 32 messages a day (SW-086).

Primitives: X25519 [RFC 7748], ML-KEM-1024 [FIPS 203], SHA-256, HMAC, HKDF [RFC 5869], ChaCha20 [RFC 8439]. HMAC and HKDF use SHA-256.

Integers are big-endian. `‖` is concatenation. Quoted strings are ASCII, with no terminator. All fields have a fixed length, so no concatenation is ambiguous.

## 2. Shape

It is a Double Ratchet with one difference: the root step is hybrid.

A single counter, the **step**, numbers the sending chains. Bruno sends the even steps, Alice the odd ones. Each side opens step `s+1` only after receiving a message of step `s`. A step is therefore one direction, and a round trip is two steps.

| Step | Sender | X25519 | Field `kem` (1632 bytes) |
|---|---|---|---|
| 0 | Bruno | `DH(R_0, PK_A)` | `IK_B (32) ‖ EK_B (32) ‖ ct_0 (1568)`: the handshake |
| odd | Alice | `DH(R_s, R_{s-1})` | `ek_s (1568) ‖ zero (64)`: a new ML-KEM key |
| even, from 2 | Bruno | `DH(R_s, R_{s-1})` | `ct_s (1568) ‖ zero (64)`: encapsulated to `ek_{s-1}` |

`R_s` is the X25519 ratchet key that the sender of step `s` generates for it. `R_s` and `kem_s` are the same in every message of the step. Every message thus carries all that is needed to open its step: losing any subset of messages cannot leave the PQ part behind the classical one.

**SW-114.** The sender MUST generate `R_s`, and with it `ek_s` or `ct_s`, at the first send of step `s` and not earlier. It MUST NOT use them in another step.

## 3. Handshake

It has the shape of PQXDH, without prekey server and without signatures.

The public block of the inviter is 1636 bytes:

| Offset | Length | Field |
|---:|---:|---|
| 0 | 1 | version `0x01` |
| 1 | 1 | suite `0x01` |
| 2 | 2 | zero |
| 4 | 32 | `IK_A`, X25519 |
| 36 | 32 | `PK_A`, X25519 |
| 68 | 1568 | `ek_A`, ML-KEM-1024 |

The names come from PQXDH. Here no key is an identity that lasts: `IK_A` and `IK_B` too live for one handshake only. The three private keys belong to this invitation, and SW-132 and SW-138 say when they are deleted. The private key of `ek_A` is stored as its 64-byte seed.

**SW-110.** The replier MUST use the block only after verifying `auth_hash` (SW-130). Then, before any other operation with its fields, it MUST check version, suite, zero bytes and the modulus check of FIPS 203 on `ek_A`. If a check fails there is no session.

Bruno may have drawn `IK_B` and `EK_B` before reading the block; in person he must (SW-140). After the checks he encapsulates to `ek_A` with fresh randomness, obtaining `ct_0` and `SS_0`, and draws `R_0`.

```
th   = SHA-256("SigyloWire/1/e2e/transcript" ‖ auth_hash ‖ block (1636) ‖ IK_B ‖ EK_B ‖ ct_0)
ikm  = "SigyloWire/1/e2e/handshake" ‖ DH(IK_B, PK_A) ‖ DH(EK_B, IK_A) ‖ DH(EK_B, PK_A) ‖ SS_0
hs   = HKDF-Extract(salt = oob_secret, ikm)
RK_h ‖ flow_seed = HKDF-Expand(hs, "SigyloWire/1/e2e/session" ‖ th, 64)
```

`th` is the `transcript_hash` of RFC 0001, §7.2. `flow_seed` (32 bytes) feeds the roots of the flows, in the same section. Step 0 follows at once.

**SW-111.** Both sides MUST derive `th`, `RK_h` and `flow_seed` exactly as above. An X25519 result of 32 zero bytes is a refusal, here and in every root step.

**SW-112.** After the derivation both sides MUST delete `oob_secret`, `ikm` and `hs` from the session. Bruno MUST also delete the private halves of `IK_B` and `EK_B`.

## 4. Root step

```
ikm_s = DH_s                     (32)   s = 0 or odd
ikm_s = DH_s ‖ SS_s              (64)   s even, from 2
prk   = HKDF-Extract(salt = RK, ikm_s)
RK' ‖ CK_s = HKDF-Expand(prk, "SigyloWire/1/e2e/root" ‖ th ‖ s (u32) ‖ R_s ‖ R_{s-1} ‖ SHA-256(kem_s), 64)
```

For `s = 0`, `RK` is `RK_h` and `R_{-1}` is `PK_A`. `RK'` replaces `RK`, and `CK_s` starts the chain of the step. The hash of `kem_s` binds `ek_s`, `ct_s` and, in step 0, the handshake once more.

**SW-113.** Every step MUST be derived as above from the root key of the step before. An even step from 2 on MUST include `SS_s`. There is no step, and no message, without the PQ contributions that precede it.

## 5. Chain and message keys

```
CK_{n+1} ‖ mk_n = HKDF-Expand(CK_n, "SigyloWire/1/e2e/chain", 64)
fresh    = HKDF-Expand(mk_n, "SigyloWire/1/e2e/fresh" ‖ rnd (32) ‖ plaintext (4096), 32)
ke ‖ km  = HKDF-Expand(mk_n, "SigyloWire/1/e2e/message" ‖ fresh, 64)
c        = ChaCha20(ke, nonce = 12 zero bytes, initial counter 0, plaintext)
tag      = HMAC-SHA256(km, "SigyloWire/1/e2e/tag" ‖ th ‖ envelope[0..5808])
```

`rnd` is 32 bytes from the system generator. `fresh` travels in the envelope; the recipient uses it as it is and does not recompute it.

The all-zero nonce is safe because `(ke, km)` encrypts a single plaintext. `fresh` guarantees it twice: through `rnd` and, if a cloned machine repeats `rnd`, through the plaintext. In that case only identical messages give identical bytes.

**SW-115.** Every encryption MUST use new `rnd` and MUST derive `fresh` from `rnd` **and** the plaintext. `rnd` MUST NOT be sent.

## 6. Envelope

| Offset | Length | Field |
|---:|---:|---|
| 0 | 4 | version `0x01`, suite `0x01`, zero (2) |
| 4 | 4 | `step` |
| 8 | 4 | `pn`: messages of step `s-2`; zero in steps 0 and 1 |
| 12 | 4 | `n`: position in the step, from 0 |
| 16 | 32 | `fresh` |
| 48 | 32 | `R_s` |
| 80 | 1632 | `kem_s` |
| 1712 | 4096 | `c` |
| 5808 | 32 | `tag` |
| **5840** | | |

`pn` counts the envelopes committed (§8), sent or not.

**SW-116.** An envelope is always 5840 bytes. Before any derivation the recipient MUST refuse one with another length, version or suite, with reserved bytes or padding of `kem` other than zero, with a `step` whose parity is not that of the sender, with `n ≥ 2000`, with `pn > 2000`, or with `pn` other than zero in steps 0 and 1.

**SW-117.** The recipient MUST compare the whole tag in constant time before decrypting and before saving anything. The tag MUST NOT be truncated.

## 7. State

- **Session:** `th`, `RK`, role, `today`, recovery day (SW-129), day of the last repeated deposit (SW-119), reply requested or not (SW-124).
- **Sending:** `step`, `CK`, `n`, `pn`, the private half of `R_s`, `kem_s`, the last envelope; for Bruno, also envelope 0 of step 0 until he accepts step 1; for Alice, the 64-byte ML-KEM seed of `ek_s` with the day it was made. Or "to be opened", with the number of messages of the previous sending step, which becomes `pn`.
- **Receiving:** `step`, `CK`, `n`, the digest `SHA-256(R_s ‖ kem_s)`, the peer's `R_s` and, for Bruno, the peer's `ek_s`. Or "none yet": only Bruno can be there, until step 1. Alice's session exists only after step 0.
- **Skipped keys:** `(step, n, mk, day stored)`.
- **Closed steps:** `(step, digest, day closed)`, for the receiving steps already passed.

**SW-128.** A session has a single owner. Sending, receiving and the new day MUST NOT run at the same time on the same session.

## 8. Sending

1. If the sending chain is "to be opened", generate the keys of the step (SW-114) and do the root step.
2. Derive `mk_n`, encrypt, delete `mk_n` and keep the envelope as last envelope.
3. Save the new state and the blob in one transaction. Only then may the blob leave.

**SW-118.** The envelope MUST NOT be available outside the session before its state and its blob are saved together (SW-052).

**SW-119.** When to send content without confirmation again, and when to stop, is in RFC 0001, §7.4 and §9.3. Every time, it MUST be encrypted again as a new message, with the same `msg_id`. An old envelope MUST NOT be put in a new slot, with three exceptions. In all of them the 5840 bytes are the same and the blob is new:

1. **At the cap.** A step carries at most 2000 messages. After the last one the client MUST NOT encrypt anything new in that step: the outcome is "awaiting reply", and the mail stays queued. Once a day the client MUST deposit the last envelope again.
2. **When a reply is due** after a duplicate (SW-124), the last envelope, at most once a day.
3. **The reply to the invitation,** that is envelope 0 of step 0, as SW-132 and SW-145 say.

The limit of once a day is one for the first two cases together: the day of the last repeated deposit is saved in the state, in the transaction that saves the new blob.

The last envelope MUST be deleted when a message of the next step is accepted, and envelope 0 of step 0 when step 1 is.

The last envelope opens the step at a peer that has missed all the others. A peer that already has it refuses it as a duplicate. Without these rules, a long loss in one direction could stop both sides at the cap, each waiting for the other, forever.

## 9. Receiving

`r` is the current receiving step. For Bruno before any message, `r = -1`, with an empty chain at position 0. For Alice before any message only step 0 is acceptable.

**SW-120.** After the checks of SW-116 the recipient MUST act according to `step`:

| `step` | Condition | What it does |
|---|---|---|
| below `r` | the step is among the closed ones and the digest matches | uses the skipped key |
| `r` | the digest matches | if `n` is below the position of the chain, uses the skipped key; otherwise skips up to `n` |
| `r + 2` | we have opened step `r + 1`, and `pn` is not below the position of chain `r` | stores the keys of `r` up to `pn`, deletes that chain, adds `r` to the closed steps, does the root step, skips up to `n` |
| any other | | refuses |

If the condition is not met, or the skipped key does not exist, it MUST refuse without any derivation. The empty chain `-1` is not added to the closed steps.

**SW-121.** The recipient works on a candidate state. A refusal MUST leave the session state as it was, skipped keys included. Only the ACK_DELETE is saved (SW-061). It costs at most one root step and 3999 chain steps, plus the handshake for Alice's first message.

**SW-122.** The new state, the plaintext and the pending ACK_DELETE MUST be saved in one transaction, after the tag and the checks of SW-123. When a new step is opened, the same transaction deletes our private half of `R_{r+1}` and, for Alice, the seed of `ek_{r+1}`; the sending chain becomes "to be opened".

**SW-123.** Bruno MUST refuse a message that opens a step whose `ek_s` fails the modulus check of FIPS 203. ML-KEM does not report an altered ciphertext: a decapsulation without error proves nothing, only the tag does.

**SW-124.** On the network all outcomes are equal: the ACK_DELETE of SW-061 follows the opening of the **blob layer**, whatever the session answers. Otherwise the mailbox would recognise the duplicates. Inside the client a refusal is of one of two kinds:

- **duplicate:** the digest matches, but no key is left for a position already passed. The client stays silent;
- **diverged:** every other refusal. Malformed envelope, impossible step, digest different or unknown, `pn` below the position, X25519 result of zeros, invalid `ek_s`, wrong tag. Someone holds or has restored an old copy of the state, or the peer is faulty. The client MUST show a notice and suggest a new invitation. The session goes on by itself if the next messages are good.

Moreover, the session MUST tell the client that a **reply is due** in two cases:

- it accepts a message of the current step with `n = 1999`: the peer is at the cap. The client sends a new message, with only confirmations if there is no mail. The request is saved in the state, in the transaction of SW-122, until our next step is open. If it is already open nothing is saved: the repeated deposits of the peer fall under the next case;
- it refuses as duplicate a message of the **current** receiving step while our own next step is open: perhaps the peer has not seen it. The client deposits our last envelope again, at most once a day. If our sending step is full, the daily deposit of SW-119 is already this reply.

Both use an ordinary deposit turn: the traffic does not change (SW-080).

These rules judge only the messages of the definitive flows. Those found in `inv/B` after a reply has been accepted, or when the invitation no longer exists, go only to SW-146 and never to the session.

**SW-125.** Alice MUST NOT store a session before the tag of its first message has been verified. On success the private keys of the invitation are deleted in the same transaction (SW-138). On refusal they stay (SW-132).

## 10. Skipped keys, new day, restore

**SW-126.** Skipping derives every position, but MUST store only the last 512 below `pn` and the last 512 below `n`. The two windows limit what a single skip stores: the keys stored before it stay. In total a session keeps at most 2048 skipped keys: beyond that, those with the lowest `(step, n)` are deleted first. A key MUST be deleted when it is used. A session remembers at most 1024 closed steps: beyond that, the lowest are deleted first.

With 32 messages a day and blobs that live 15 days, only the last 480 positions can still arrive. 512 corresponds to 16 days. Repeated envelopes (SW-119) do not break the bound: when it is deposited again, an envelope is always the highest position of its step, or position 0 of step 0 for a peer that has no session yet, and the repeats stop before we open our next step. Only the reply can still be repeated after that, in `inv/B` (SW-145), and there it never reaches an existing session (SW-124). With one new message per step at least, at most 512 steps close in 16 days.

**SW-127.** Whenever `today` advances, and before anything else, the client MUST delete the skipped keys with `today ≥ day stored + 16` and the closed steps with `today ≥ day closed + 16`, and save. No message is needed for this to happen. The 16 days are the 15 of a blob plus the early deposit of SW-023.

**Restore.** Session state never enters a backup, and after a restore every session is closed (SW-075, SW-135). A disk image taken back to an earlier moment cannot be recognised locally:

- the keys stay unique, thanks to `fresh`;
- a fork inside an open sending chain is **silent**. Both copies use the same `R_s` and `kem_s`, so the digest is the same: the recipient accepts the first message of each position and refuses the other as a duplicate. Only the missing confirmations of RFC 0001, §9.3 reveal it;
- a fork becomes "diverged" only once a copy opens a new step, with keys of its own. The notice appears at whichever side reads a message of the other version;
- a rollback in the middle of a chain loses messages as duplicates. Only the missing confirmations of RFC 0001, §9.3 reveal it, and lead to encrypting the content again.

**SW-129.** The **recovery day** is the day on which this device last created KEM material that has entered the root. For Alice it is the day she generated the `ek` used by the last even step she accepted; for Bruno, the day he opened his last even step. The client MUST show it when it is more than 7 days old. It MUST NOT use the day on which the step was completed: whoever copied the older `ek` seed can still read that step.

## 11. Claims

These are the properties we intend. They are arguments and tests, not proofs.

1. **Agreement.** Both sides derive the same key for `(step, n)`, or the message is refused.
2. **One use.** No `(ke, km)` encrypts two different plaintexts, even after a crash, a rollback or a repeated `rnd`.
3. **At most once.** A plaintext is delivered at most once per `(step, n)`, if the recipient's state is not rolled back.
4. **Unchanged on refusal,** with bounded work (SW-121).
5. **Liveness.** After any loss, reordering, duplication or absence, the session goes on as soon as blobs pass again in both directions, if the state is not rolled back. Before Alice has read a first message, the limit is the life of the invitation. A first reply lost after both mailboxes have answered OK is repeated only after 14 days, and never after the expiry day (SW-145): if none arrives, the contact needs a new invitation.
6. **Forward secrecy.** From the state at an instant, no message already opened can be decrypted.
7. **Recovery** after a one-time copy of the state, against an adversary who afterwards only listens. See the table below.
8. **Hybrid.** The content stays secret if either X25519 or ML-KEM falls, not both.
9. **No downgrade.** Every step descends from all the KEM secrets of the even steps up to it. There is no bound in days: it depends on both writing.
10. **Size.** Every envelope is 5840 bytes.

**Recovery table.** `L` is the highest step in the victim's state at the moment of the copy: its own if the sending chain is open, otherwise the receiving one. The table gives the first step that is secret again.

| Victim, and its sending chain | No primitive broken | X25519 broken | ML-KEM broken |
|---|---|---|---|
| Alice, open (`L` is hers) | `L+2` | `L+3` | `L+2` |
| Alice, to be opened (`L` is Bruno's) | `L+1` | `L+2` | `L+1` |
| Bruno, open (`L` is his) | `L+2` | `L+2` | `L+2` |
| Bruno, to be opened (`L` is Alice's) | `L+1` | `L+1` | `L+1` |

With X25519 broken Alice recovers one step later than Bruno: the KEM secret that heals her is the one Bruno encapsulates to her next `ek`.

## 12. Known limits

- The composition is ours. The published proofs of Signal and of PQ3 do not cover it.
- The replier is authenticated only as RFC 0001, §7.2 says.
- Recovery needs both to write.
- Whoever holds a live copy of the state and is active can keep impersonating. The ratchet recovers only against those who listen.
- Whoever holds the roots of the flows reads the headers of the envelopes until a RESEED heals the flow (RFC 0001, §7.4). It heals only if it is sent in a step that has already recovered (§11): in an earlier one the copy of the state reads the new secret too. If the other side never writes, it never heals.
- Skipped keys weaken forward secrecy for up to 16 days.
- A one-fragment message can be delivered twice. SW-119 repeats the last envelope with no final day, while the recipient forgets a `msg_id` after 31 days (RFC 0001, SW-077). It takes an envelope that holds the copy of a one-fragment message and that the session of the recipient receives for the first time more than 31 days after completing the message: of a longer message only one fragment is repeated, and the others have expired by then. The repeats begin only when a step is full, that is after at least about 62 days (2000 envelopes at 32 a day) in which no reply to that step has arrived. If the full step is the sender's, no message that the recipient writes in reply reaches the sender in all that time, confirmations of RESEED included.
- A leaked root key exposes the classical and the PQ part together. In Signal's parallel ratchets it would expose only one.

## 13. Questions for the external reviewer

1. **One hybrid root or two ratchets.** Signal runs a classical and a PQ ratchet in parallel and combines their message keys. We mix both secrets into one root key. What is lost, beyond the last limit of §12?
2. **Distance from PQ3.** PQ3 too mixes both secrets into one root key, but signs its messages and differs in curve, hash, KEM parameters and frequency (§14). Which steps of its analyses can be reused?
3. **`oob_secret` as salt.** Is `HKDF-Extract` still a good extractor for `ikm` if the salt is public, or has little entropy, in the worst case? Does the handshake then fall back exactly to the guarantees of its DH and KEM secrets? The same value is also the salt that derives the roots of the flows (RFC 0001, §7.2): does the label at the start of `ikm` separate the two uses?
4. **`ek` always on the same side.** Only the inviter generates ML-KEM keys in the ratchet, only the replier encapsulates. Is the asymmetry of the recovery table its only consequence?
5. **`mk` used twice.** The same `mk_n` is the PRF key for `fresh`, over the plaintext, and for `(ke, km)`. Is the separation by label enough? Does the public `fresh` reveal anything about the plaintext?
6. **The IK keys.** In a block used once, does `IK` add anything to `PK` and `EK`? Could `DH(IK_B, PK_A)` and `DH(EK_B, IK_A)` be removed?
7. **Forward secrecy with skipped keys.** [CJR] found three attacks on the forward secrecy of Signal's Double Ratchet: a key derived from a chain that did not exist yet, an unconfirmed session that was saved, a replayed first message with an X25519 key altered without changing the result. We believe that SW-120, SW-125, SW-138 and the presence of every public key in `th` exclude them. Is it so?

## 14. Differences from the Signal specifications

| Signal | Here | Why |
|---|---|---|
| Triple Ratchet: classical ratchet and sparse PQ ratchet in parallel, message keys combined [DOUBLERATCHET], [MLKEMBRAID] | One ratchet, both secrets in the root step | A blob has 2006 bytes left over in every message: a whole ML-KEM key or ciphertext always fits. No chunks, no erasure code, no second state machine |
| ML-KEM-768 in the ratchet | ML-KEM-1024 everywhere | Costs nothing in a fixed-size blob. One parameter set |
| Signed prekeys, one-time prekeys, last-resort KEM key | One block per invitation, used once | No prekey server, no reused key |
| XEdDSA signatures on the prekeys | `auth_hash` | The invitation authenticates the block out of band |
| Zero salt in PQXDH | `oob_secret` as salt | A secret exchanged out of band adds to the hybrid one |
| New ratchet key on receipt | At the next send | An option of Signal's own specification: the key lives for less time |
| Nonce or IV from the message key | `fresh` in the derivation, tied to the plaintext too | Two copies of a state never use one key for different messages |
| Limit on the keys skipped in a chain | Limit on the positions of a step, window of stored keys, last envelope deposited again, reply due | No jump can end a session after a long absence |
| Header in the clear, or encrypted in a variant | Inside the blob layer | The mailbox cannot link the slots |

**PQ3.** Apple's iMessage PQ3 also derives a single chain of root keys from both kinds of secret. Every root key comes from the previous root key, an ECDH secret and, when there is one, a KEM secret; without it, zero bytes take its place [PQ3-SEC25]. The KEM ratchet runs about every 50 messages and at least once every 7 days [PQ3]. The resemblance ends there. PQ3 uses P-256, HKDF-SHA384 and Kyber-768 in the ratchet, and signs every message with the sender's identity key.

The analysis in [PQ3-SEC25] is symbolic. It proves with Tamarin secrecy and, except for the messages at session start, injective agreement for a detailed model of PQ3, against an active network adversary who can compromise single keys and who may have a quantum computer. It includes both ratchets with unbounded loops. It leaves out session handling, and the authors call it an open question whether the guarantees transfer in full to iMessage. **It proves nothing about SigyloWire.** It only shows that a single hybrid root is a shape that has been studied.

## 15. Tests

They are written **before** the code. Clock and random generator are injected.

| Test | Requirements |
|---|---|
| Official vectors: NIST ACVP for ML-KEM-1024 (key generation, encapsulation, decapsulation, key check); RFC 7748 and Wycheproof for X25519 | SW-110, SW-111, SW-123 |
| `session_v1` vectors, generated by an independent Python implementation (`crates/sigylowire-crypto/tests/vectors/generate_session.py` and `session_v1.txt`): block, `th`, `RK_h`, `flow_seed`, root steps, message keys, whole envelopes, single envelopes with their outcome | SW-110, SW-111, SW-113, SW-115, SW-116 |
| Block with every bit of version, suite and zero bytes flipped, or with a non-canonical `ek_A`: refused, no DH and no encapsulation. Block not yet verified: cannot be passed to the handshake | SW-110 |
| Low-order X25519 key in each of `IK_A`, `PK_A`, `IK_B`, `EK_B`, `R_s`: refused, state unchanged | SW-111, SW-121 |
| After the handshake: `oob_secret`, `ikm`, `hs` and the private halves of `IK_B` and `EK_B` absent from state and store | SW-112 |
| Changing only `DH_s` or only `SS_s` changes the root key and all the later ones; a step 2 without `SS_2` is refused | SW-113 |
| No ratchet key exists between the receipt and the next send. Same `R_s` and `kem_s` in all the messages of a step, different in every step | SW-114 |
| Two copies of a state: same `rnd` and different plaintext, different `rnd` and same plaintext: different keys. `rnd` absent from the envelope | SW-115 |
| Envelope of 5839 and 5841 bytes; `n` 1999 accepted and 2000 refused; `pn` 2001; `pn` 1 in steps 0 and 1; wrong parity: refused with zero derivations | SW-116 |
| Every bit of the envelope flipped, one at a time, in steps 0, 1 and 2: refused, nothing decrypted, state unchanged; the original is then accepted | SW-117, SW-121 |
| Simulated crash at every step of sending: no envelope outside before the save, no `(ke, km)` for two plaintexts | SW-118 |
| Everything lost in one direction until both are at 2000 messages: nothing new encrypted, one deposit a day of the same 5840 bytes, after a restart too; when the link heals the session goes on. A peer that has the last envelope refuses it as a duplicate | SW-119, SW-124 |
| At the cap, with the copy of a one-fragment message as last envelope, first received 30 and 32 days after completing the message: delivered once and twice (limit of §12) | SW-119 |
| At the cap and with a reply due on the same day, before and after a restart: a single repeated deposit | SW-119, SW-124 |
| Content without confirmation: new envelope, new position, same `msg_id`. No old envelope in a new slot outside the three exceptions. Envelope 0 of step 0 available until step 1 is accepted, then absent | SW-119 |
| `n` 1998 accepted: no reply due; 1999: due, after a crash and restart too; 1999 with our next step already open: nothing saved. Our step full and a duplicate received: one deposit a day, not two. Duplicate of the current step with our next step open: due, one deposit a day; with it not yet open, or duplicate of a closed step: not due. Same number and instants of frames in all cases | SW-080, SW-124 |
| Loss, reordering and duplication at random, over many steps, compared with the model: every delivered plaintext is right and delivered once | SW-120, SW-122 |
| Every subset of the messages of a step lost except one: the step opens, PQ part included | SW-113, SW-120 |
| Steps `r-1`, `r+1`, `r+3`, maximum; `r+2` with `r+1` not opened; `pn` below the position; Bruno without a receiving chain: refused as diverged with zero derivations | SW-120, SW-124 |
| Message of a closed step: with a stored key accepted once, then duplicate; with another digest diverged, even if the key is there; of a step no longer listed diverged | SW-120, SW-124 |
| Refusal with the greatest work: at most one root step and 3999 chain steps | SW-121 |
| Simulated crash at every step of receiving: state, plaintext and pending ACK_DELETE all saved or none | SW-122 |
| Non-canonical `ek_s` under a valid tag: refused, state unchanged | SW-123 |
| Same deletions seen by the mailbox for a good message, a duplicate and a diverged one | SW-124 |
| Every cause of refusal in the list of SW-124: the right kind. The next good message is accepted | SW-124 |
| Two copies of a state with the sending chain open: for each position the first message is accepted and the other is a duplicate, without notice, and the content that did not get through is never confirmed. Then a copy opens a new step: the first message of the other version is "diverged", with a notice | SW-124 |
| First message with a wrong tag: no session saved, keys of the block still present, the good one is then accepted. Crash at every step: session and deletion together | SW-125 |
| Jump from 0 to 1999 in both chains: at most 512 keys below `pn` and 512 below `n`; at 2049 keys the lowest `(step, n)` is deleted. Key used twice: the second time duplicate | SW-126 |
| Message found in `inv/B` after acceptance, even a valid one of the session: SW-146 alone sees it, session unchanged | SW-124 |
| Two skips in a row of 600 positions: 512 keys from each, the first ones still there | SW-126 |
| Key stored and step closed on day `d`: still there on `d + 15`, absent on `d + 16`, without messages and after a restart too. A day equal or earlier changes nothing. 512 steps closed in 16 days: all listed; at the 1025th the lowest goes | SW-126, SW-127 |
| Negative compilation: two operations at once on one session | SW-128 |
| Recovery day for both roles over a long exchange: equal to the generation day of the material, not to the day of the step. Recovery stalled because one side does not write: shown after 7 days, not before | SW-129 |
| Copy of the state in each of the four rows of §11: with the secrets of a broken primitive given to the adversary, the first secret step is that of the table | SW-113, SW-114 |

## 16. Libraries

Versions read on 2026-12-29. All of them are already in `Cargo.lock`: the session adds no new library.

| Use | Library | Status |
|---|---|---|
| X25519 | `x25519-dalek` 3.0.0 | Already used by `x-wing` |
| ML-KEM-1024 | `ml-kem` 0.3.7 | **Never audited**, as its README states. 0.3.8 requires Rust 1.89, above the 1.88 of the workspace |
| Cipher | `chacha20` 0.10.2 | See RFC 0001, §13 |
| MAC, derivation, hash | `hmac` 0.13.0, `hkdf` 0.13.0, `sha2` 0.11.3 | No known audit |

The traits and the crates that contain them are in [RFC 0002, §6.4](0002-workspace.md#64-client-in-sigylomail-client).

## 17. References

- **[PQXDH]** The PQXDH Key Agreement Protocol, Signal, revision 3, last updated 2024-01-23. <https://signal.org/docs/specifications/pqxdh/>
- **[DOUBLERATCHET]** The Double Ratchet Algorithm, Signal, revision 4, 2025-11-04. It includes the Triple Ratchet. <https://signal.org/docs/specifications/doubleratchet/>
- **[MLKEMBRAID]** The ML-KEM Braid Protocol, Signal, revision 1, last updated 2025-09-26. <https://signal.org/docs/specifications/mlkembraid/>
- **[FIPS 203]** Module-Lattice-Based Key-Encapsulation Mechanism Standard, NIST, August 2024. <https://csrc.nist.gov/pubs/fips/203/final>
- **[RFC 7748]** Elliptic Curves for Security. <https://www.rfc-editor.org/rfc/rfc7748>
- **[RFC 5869]** HKDF. <https://www.rfc-editor.org/rfc/rfc5869>
- **[RFC 8439]** ChaCha20 and Poly1305. <https://www.rfc-editor.org/rfc/rfc8439>
- K. Bhargavan, C. Jacomme, F. Kiefer, R. Schmidt, Formal verification of the PQXDH Post-Quantum key agreement protocol for end-to-end secure messaging, USENIX Security 2024. <https://www.usenix.org/conference/usenixsecurity24/presentation/bhargavan>
- Y. Dodis, D. Jost, S. Katsumata, T. Prest, R. Schmidt, Triple Ratchet: A Bandwidth Efficient Hybrid-Secure Signal Protocol, EUROCRYPT 2025, ePrint 2025/078. <https://eprint.iacr.org/2025/078>
- B. Auerbach, Y. Dodis, D. Jost, S. Katsumata, R. Schmidt, How to Compare Bandwidth Constrained Two-Party Secure Messaging Protocols, USENIX Security 2025. <https://www.usenix.org/conference/usenixsecurity25/presentation/auerbach>
- **[CJR]** V. Cheval, C. Jacomme, J. Richards, Automated formal analysis of Signal's Double Ratchet: attacks, fixes and security proofs, IEEE S&P 2026, ePrint 2026/727. <https://eprint.iacr.org/2026/727>
- **[PQ3]** iMessage with PQ3, Apple Security Research, 2024. <https://security.apple.com/blog/imessage-pq3/>
- **[PQ3-SEC25]** F. Linker, R. Sasse, D. Basin, A Formal Analysis of Apple's iMessage PQ3 Protocol, USENIX Security 2025, ePrint 2024/1395. <https://eprint.iacr.org/2024/1395>
