# RFC 0001: SigyloWire v0.1

| | |
|---|---|
| Status | Draft, under adversarial review |
| Date | 2026-12-29 |
| Scope | SigyloWire network protocol and obligations of the SigyloMail client. The E2E handshake and ratchet are in [RFC 0003](0003-e2e-session.md) |
| Code | In progress, in `crates/`: this document remains the source for design, implementation and tests |

SigyloWire is an asynchronous messaging protocol similar to email: mailboxes, forwarding, clients that are often offline. It protects content and above all metadata: who writes to whom, from where and when. It combines a layered mixnet with blind mailboxes, and uses hybrid classical + post-quantum (PQ) cryptography at every point where a secret recorded today could be opened tomorrow.

**It is not ready to protect real people.** The layered codec (§6) and the E2E session ([RFC 0003](0003-e2e-session.md)) are our own compositions of existing primitives and require an external cryptographic review before any use other than testing.

**MUST**, **MUST NOT** and **SHOULD** have the meaning given in RFC 2119 and RFC 8174. The `SW-nnn` requirements are verifiable: each one has a test in §15, or in [RFC 0003, §15](0003-e2e-session.md#15-tests) for SW-110 to SW-129, which are defined there. Numbers marked *(estimate)* are calculations, not measurements.

## Contents

1. [Main decisions](#1-main-decisions)
2. [Vocabulary](#2-vocabulary)
3. [Threat model](#3-threat-model)
4. [Architecture](#4-architecture)
5. [Time and epochs](#5-time-and-epochs)
6. [Wire format](#6-wire-format)
7. [Identity, slots and addressing](#7-identity-slots-and-addressing)
8. [Commands](#8-commands)
9. [E2E cryptography](#9-e2e-cryptography)
10. [Cover traffic](#10-cover-traffic)
11. [Anti-spam and DoS](#11-anti-spam-and-dos)
12. [Post-quantum status](#12-post-quantum-status)
13. [Mature libraries and our own parts](#13-mature-libraries-and-our-own-parts)
14. [Edge cases](#14-edge-cases)
15. [Requirements and tests](#15-requirements-and-tests)
16. [Accepted limits and open questions](#16-accepted-limits-and-open-questions)
17. [References](#17-references)

## 1. Main decisions

| Decision | v0.1 choice | Price |
|---|---|---|
| Mixnet layers | X-Wing hybrid KEM for every hop, format in the style of Outfox | 1192 bytes of header per layer |
| Frame size | 16384 bytes, the only one | about 43 MB per day upstream and 54 downstream with the standard profile |
| Authorisation on slots | Hash preimages, no signatures | no mailbox shared between more than two people |
| E2E | Our own hybrid ratchet, from Signal's public specifications, with library primitives ([RFC 0003](0003-e2e-session.md)) | not audited: it requires an external cryptographic review (L20). The authentication of the replier is not PQ (L10) |
| Reads | One per slot, at a constant rate, on dummy flows too | delivery in tens of minutes, not in seconds |
| Anti-spam | RSA blind tokens plus optional proof of work | the unforgeability of the tokens is not PQ |
| Node admission | List signed by known authorities | network not open to everyone |

## 2. Vocabulary

One concept, one name. The table links the domain term, the bytes on the wire and the section that defines it.

| Term | Meaning | On the wire | § |
|---|---|---|---|
| Frame | Unit transmitted on every link | 16384 bytes | 6.1 |
| Layer | Portion of the header that only one node can open | 1192 bytes | 6.2 |
| Cell | Content of the payload opened at the last hop: request or response | 11560 bytes | 6.4 |
| SURB | Single-use return path | 4836 bytes | 6.5 |
| Blob | Encrypted content of a slot, opaque to the mailbox | 6144 bytes | 6.6 |
| Epoch | Validity period of the mix keys, 1 hour | `u32` | 5 |
| Slot day | Derivation period of the slots, 24 hours | `u32` | 5 |
| Epoch document | State of the network, signed by the authorities | DIR frame | 5.3 |
| Edge | Node that acts as both gateway and mailbox | 32-byte `NodeId` | 4 |
| Flow | Sequence of slots in a single direction between two contacts | never visible | 7 |
| Dummy flow | Flow that the client writes and reads by itself | identical to a real one | 10 |
| Reply card | QR code with which the replier answers an in-person invitation | never transmitted | 7.2 |
| Pending contact | Contact from a remote invitation whose safety code has not been confirmed: it cannot be written to | never visible | 7.2 |
| `ReplayTag` | Fingerprint of a frame for a single hop | never transmitted | 6.7 |
| `WriteCap` | Right to write a slot: (`w`, `hd`) | in DEPOSIT | 7.3 |
| `DeleteCap` | Right to delete it: (`d`, `hw`) | in ACK_DELETE | 7.3 |

## 3. Threat model

### 3.1 What is promised

"Not linking deterministically" is too weak: even a link that is correct 99% of the time satisfies it. The property is measured with a game: the adversary chooses two configurations, for example "Alice writes to Bruno" and "Alice writes to Carla", the system runs one of them at random and the adversary has to guess which. The **advantage** is `|2·Pr[guess] − 1|`: 0 means a random guess, 1 means always knowing the answer.

| | Adversary | What it sees or does | v0.1 goal |
|---|---|---|---|
| A1 | Local passive (ISP, Wi-Fi) | One end of the network | Knows that the user uses SigyloWire and when they are online. On activity: negligible advantage |
| A2 | Curious edge as gateway | IP and connection times | As A1. Does not see slots or contacts |
| A3 | Curious edge as mailbox | Slots, blobs, arrival times | Does not see IPs or identities. Residual correlations between slots in §16 |
| A4 | Coalition of edges and mixes | Everything the controlled nodes see | No tracing of a frame along a route that has at least one honest mix with sufficient traffic (§3.2). It does not cover timing correlation: a mailbox and a gateway of the client that collude narrow down who reads a slot even if every mix is honest (L11, L12). Near a change of epoch a frame also has less company in an honest mix, and if the gateway held a request until then, a colluding mailbox knows with certainty which connection sent it (L13) |
| A5 | Active: replay, tagging, blocking, n−1 attack | Modifies, delays or discards frames | Replays and modifications give no information beyond the loss of the frame. The n−1 attack is detected only through the losses it causes to clients (SW-085, Q7), not prevented |
| A6 | Sybil and DoS | Many fake clients or nodes | Fake nodes excluded by admission. Fake clients slowed down, not stopped |
| A7 | Global passive | All links | **No numerical guarantee in the long term.** Partial protection, to be measured in simulation |
| A8 | Future quantum adversary that records today | Archives the traffic and opens it later | Content, routes and slots stay protected |
| A9 | Active quantum adversary | Breaks X25519, RSA and Ed25519 in real time | Confidentiality and anonymity remain, except in the last case. It can forge tokens (§11). If it has also intercepted `inv`, it still cannot impersonate the inviter nor read what the replier sends. If the invitation is remote it can impersonate the replier, but receives no user content before the safety code is compared, provided the user really compares it. If it is in person, `inv` is not enough: it must also have photographed the reply card (§7.2, §12) |
| A10 | Temporary compromise of the device | Copies the keys at one instant | Past and future protected within the limits of §9.4 |

Out of scope: permanently compromised device, malicious contact who reveals what they receive, physical security, hiding the very fact of using SigyloWire.

### 3.2 The limits, in numbers

There is a theoretical limit: against a global adversary a system can have only two properties among strong anonymity, low bandwidth and low latency [TRILEMMA]. SigyloWire pays in latency and in bandwidth, but not as much as the strong guarantee would need.

**Concurrent users are needed.** Clients are the only crowd to hide in. With the standard profile, 2 mixes per layer and a mean delay of 60 s, each mix holds on average about 1.8 frames per online user *(estimate)*: about 90 with 50 users, 1800 with 1000. The number of frames, however, never exceeds the true anonymity set, that is, the online users. With 10 users, anonymity is among 10 people, whatever the cryptography.

**Malicious mixes matter.** If a fraction `f` of the mixes in every layer is controlled by the adversary, a frame crosses only malicious mixes with probability `f³`. With `f = 0.1` it is 1 in 1000. A client emits thousands of frames per day, so some entire route will be traced. To link the sender and recipient of the same blob by tracing, one must control the mailbox that hosts it **and** trace both a DEPOSIT and a FETCH of the same slot. If the mailbox is already controlled, the probability is about 1 in 6000 per message *(estimate, with f = 0.1 and about 20 reads per replica; it already counts both ways of every exchange, that is a probability of about 2f³ for each)*. Over thousands of messages it is not a rare event. This figure does not include a mailbox and a gateway that correlate times without tracing anything (L11, L12).

**Time works against us.** Whoever observes for a long time who is online and which slots fill up can narrow down the candidates with intersection attacks. On a real network such as Nym, flow classifiers have reached about 26–28% true positives with 1% false positives [MIXMATCH]. The most effective defence is to stay online always, even when not writing.

**SW-001.** The client MUST show a reduced-anonymity warning when the estimate published in the epoch document is below 100 online clients, and MUST NOT present the network as anonymous in that condition. The estimate comes from the nodes, which can lie: it is an indication, not a proof.

**SW-002.** Before declaring a level of anonymity, the project MUST measure the advantage of A3, A4 and A7 in a simulator, with 50, 500 and 5000 users and 1, 7 and 30 days of observation, and publish the results. The simulation MUST include the return routes (SW-014), the wait at the mailbox (SW-048), the marking of replies described in L11, by loss and by delay, the passive correlation of L12, and the marking by epoch of L13, with requests held by a mix and by a gateway.

## 4. Architecture

```
 Request                                                          
 client A ──TLS── edge G ──► mix L1 ──► mix L2 ──► mix L3 ──► edge M
                (gateway)                                    (mailbox)
 Response, via SURB
 client A ◄─TLS── edge G ◄── mix L3 ◄── mix L2 ◄── mix L1 ◄── edge M
```

- **Client.** Builds the routes, keeps the messages, emits traffic at a constant rate. It is the only one that knows the contacts.
- **Mix.** Belongs to one of three layers. Opens one layer, holds the frame for the time indicated by the sender, forwards it.
- **Edge.** Acts as gateway for its own clients and as mailbox for the slots. The two roles MUST be in the same node: this way the L1 and L3 mixes cannot tell requests and responses apart by who sends or receives them. The wait of SW-048 protects the same property against timing. Neither hides the `epoch`, which every mix reads: for some minutes around each change of epoch it tells some responses apart, with certainty or with good probability (L13).
- **Authorities.** Five, independent. They sign the epoch document. Four are needed.
- **Token issuer.** Signs blind tokens. Does not see slots or messages.

A request and its response cross six mixes. Each layer is chosen at random, independently for every frame.

**SW-010.** A node MUST NOT appear in more than one layer, and the epoch document MUST state the operator of every node. The client chooses the three mixes uniformly among the triples whose operators are all different, **without considering** the operators of the gateway and of the mailbox. If it excluded the gateway's operator, the mailbox would see which operators never appear as the last mix and would deduce the client's gateways from that.

**SW-011.** The client MUST use **two fixed gateways**, of different operators, with two independent frame streams of equal rate. It changes one only if it stays unreachable for more than 24 hours or leaves the epoch document. Changing them often shows the user to more observers.

**SW-013.** A request to a mailbox MUST enter and return through a gateway of an operator different from that of the mailbox. With a single gateway, the edge that also hosts the slot would see IP, slot and times on its own. If the other gateway is not reachable, the request waits, except a closing FETCH, which is then not sent at all (SW-089). The price is that two operators, instead of one, know the user's IP.

**SW-014.** The client MUST draw the three mixes of the return route as in SW-010, with the delays of SW-084, independently of the way in. The rule is the same for all requests. The route ends at the gateway through which the request entered (SW-013).

**SW-012.** Links use TLS 1.3 with the `X25519MLKEM768` group only [RFC10024] and ML-DSA-65 certificates, verified against the fingerprint in the epoch document. There is no classical fallback. Session resumption and 0-RTT data MUST be disabled.

**SW-015.** `session_id` is the 16-byte output of the TLS 1.3 exporter [RFC8446] with label `EXPORTER-SigyloWire session` and empty context. Client and gateway compute it on their own for every connection and never transmit it on that link. It ends with the connection.

A frame always corresponds to one TLS record, or to a group of records of fixed length. Whoever cannot expose their IP to the gateway can reach it through Tor: SigyloWire does not require it.

## 5. Time and epochs

### 5.1 Mix epoch

All times are Unix UTC seconds.

```
E(t)          = floor(t / 3600)
start(E)      = E · 3600
end(E)        = start(E + 1)
accepted(E)   ⇔ start(E) − 900 ≤ t < end(E) + 900
E_send(t)     = floor((t + 600) / 3600)
```

**SW-020.** A node accepts a MIX frame only if its epoch is accepted according to the local clock, that is, the latest time its clock has shown since the node started: a clock set back does not move the window back. No more than two epochs can be live at once.

**SW-021.** All clients MUST use `E_send(t)` for every MIX frame. A SURB has the same epoch as the frame of its request. A different rule would make the client that uses it recognisable.

The rule works because two consecutive windows overlap for 1800 s, while a round trip lasts at most 1200 s: 540 on the way in (SW-084), 120 at the mailbox (SW-048) and 540 on the way back. The margin of 60 s covers links, queues and processing of the whole round trip:

| Worst case | Instant | Limit | Margin |
|---|---|---|---|
| Last send with `E`, response after 1200 s, client behind and node ahead by 120 s | `end(E) + 840` | `end(E) + 900` | 60 s |
| First send with `E+1`, client ahead and node behind by 120 s | `start(E+1) − 840` | `start(E+1) − 900` | 60 s |

**SW-022.** At the end of the window the node MUST delete together the private key of the epoch and its replay set. Never one without the other: a set deleted first reopens replay.

The node installs the key of a new epoch while it is running: first it brings the window to the current time and closes the expired epochs, then it keeps the keys and replay sets of those still open. It refuses the key of an epoch already closed or excluded by SW-042, and a second key for the same epoch.

### 5.2 Slot day

`D(t) = floor(t / 86400)`. It governs the derivation of slots (§7), the tokens (§11) and the expiry of blobs. It is a type distinct from the epoch and the two MUST NOT be comparable in the code.

**SW-023.** A mailbox accepts DEPOSIT with `slot_day` equal to the current day or the previous one, and to the next one only in the last 240 s of the day: the client can be 120 s ahead and the mailbox 120 s behind (SW-028). A blob expires at the start of day `slot_day + 15`.

### 5.3 Epoch document

It contains: epoch, hash of the previous document, protocol version and suite, network parameters, list of the nodes with role, layer, operator, address, TLS fingerprint and X-Wing keys for epochs `E`, `E+1`, `E+2`, mailbox set for every day still readable, token key of the day, proof-of-work difficulty, loss and latency thresholds of SW-085, estimate of online clients.

**SW-024.** It is valid only if at least 4 of the 5 authorities have signed it, each with **two** valid signatures over the same bytes: Ed25519 and ML-DSA-65. With four signatures out of five, two different documents for the same epoch require at least three dishonest authorities.

**SW-025.** The client MUST refuse a document with an epoch lower than the last accepted one, or that does not link by hash to the known chain. The first document of every UTC day also contains the hash of the first document of the day before: whoever comes back after an absence verifies only those, at most 14 instead of 336. After more than 14 days only the signatures count, and the client reports it. It MUST always download it in full: asking for only some nodes would reveal the routes.

**SW-026.** The mailbox set of day `D` is fixed at 12:00 UTC of `D−1` and does not change afterwards. Sender and recipient thus compute the same placements even if a mailbox goes down.

**SW-027.** Without a valid document for the current epoch, the client stops sending. It MUST NOT use old keys nor fall back to a reduced route.

The encoding of the document is binary and canonical, and will be fixed in a separate RFC. Size: with 50 nodes, the part that changes every hour is about 81 KB, that is 5 frames *(estimate)*. With hundreds of nodes the PQ keys become the main cost and the epoch will have to be lengthened.

### 5.4 Clocks

**SW-028.** The tolerance is ±120 s. The client MUST compare its own clock with the epoch document and, if the difference is greater, correct it using at least three independent sources. Roughtime [RFC10049] is suitable, but it is an experimental protocol. The client's clock MUST NOT ever appear in a message, not even in an error. The delay at a mix and the wait of SW-048 MUST be measured with a monotonic clock, not with the system clock: if that steps back, the wait grows and an honest response can be lost.

## 6. Wire format

Big-endian integers. Offsets and lengths in bytes. Concatenation: `‖`.

### 6.1 Frame

| Offset | Length | Field | Value |
|---:|---:|---|---|
| 0 | 1 | `version` | `0x01` |
| 1 | 1 | `kind` | `0x01` MIX, `0x02` PAD, `0x03` DIR, `0x04` DELIVER |
| 2 | 1 | `suite` | `0x01` |
| 3 | 1 | `flags` | `0x00` |
| 4 | 4 | `epoch` | `u32`; in PAD and DIR zero, ignored by the receiver |
| 8 | 32 | `dest` | depends on `kind` |
| 40 | 4768 | `header` | layers, §6.2 |
| 4808 | 11576 | `payload` | §6.3 |
| **16384** | | | |

| `kind` | Allowed link | `dest` | Handling |
|---|---|---|---|
| MIX | client→gateway, node→node | `NodeId` of whoever must open the header | §6.2, §6.7 |
| PAD | client↔gateway | zero | random filler, discarded |
| DIR | client↔gateway | zero | epoch document and tokens, §8.5 |
| DELIVER | gateway→client | `surb_id` (16) ‖ zero (16) | layout in §6.5 |

**SW-030.** A frame with a length other than 16384 MUST be discarded before allocating memory based on its content. The same applies to `version`, `suite` or `flags` different from the values in the table, and to a `kind` not allowed on that link.

**SW-031.** There is no version negotiation. Version and suite are fixed by the epoch document, the same for everyone. This removes both downgrades and the splitting of users into groups.

**SW-032.** A node discards a MIX with `dest` different from its own `NodeId` before decapsulation. A gateway accepts from the client only `dest` values that are L1 mixes and forwards the frame without opening it.

`dest` is not authenticated directly: the `NodeId` enters the key derivation, so a diverted frame does not open.

**Why 16 KB.** A header for four nodes takes 4768 bytes and the request contains a second one inside the SURB. With 12288 bytes about 2.2 KB would be left for the blob, less than the E2E envelope (§9.2).

### 6.2 Layered header

One layer for each of the four nodes that open the frame: L1, L2, L3 and the final edge.

```
Layer_j = ct_j (1120) ‖ c_j ‖ mac_j (32)
c_j     = ChaCha20(ke_j, nonce = 0, routing_j (40) ‖ Layer_{j+1})
mac_j   = HMAC-SHA256(km_j, frame[0..8] ‖ ct_j ‖ c_j)
Layer_5 = empty
|Layer_j| = (5 − j) · 1192        →  4768, 3576, 2384, 1192
```

`ChaCha20(k, nonce = 0, x)` is the XOR of `x` with the keystream of RFC 8439: 12-byte all-zero nonce, initial counter 0. `frame[0..8]` are bytes 0 to 7 of the frame, always with `kind` = MIX (`0x01`), even when the client prepares a SURB and the frame does not exist yet: `epoch` is then that of the SURB.

| `routing_j` | Length | Field |
|---:|---:|---|
| 0 | 1 | `cmd`: `0x01` forward, `0x02` deliver to the mailbox, `0x03` deliver to the client |
| 1 | 3 | zero |
| 4 | 4 | `delay_ms`, `u32`, at most 600,000; zero for edges |
| 8 | 32 | next `NodeId`; or zero; or `session_id` (16) ‖ `surb_id` (16) |

Each position allows only these values. Everything else is an **invalid routing**:

| Position | `cmd` | Bytes 1–3 | `delay_ms` | Bytes 8–39 |
|---|---|---|---|---|
| `j` = 1, 2, 3 (mix) | `0x01` | zero | 0 to 600,000 | next `NodeId` |
| `j` = 4 (edge), request | `0x02` | zero | 0 | zero |
| `j` = 4 (edge), response | `0x03` | zero | 0 | `session_id` ‖ `surb_id` |

**SW-045.** A node MUST discard a frame with invalid routing even if the header is authentic. The check is part of step 4 of §6.7: it precedes the recording of `rt`, which therefore stays out of the replay set.

Derivation at node `j`, with `sk` the X-Wing private key of the epoch:

```
ss    = XWing.Decapsulate(sk, ct_j)
prk   = HKDF-Extract-SHA256(salt = "SigyloWire/1/layer", ikm = ss)
ctx   = frame[0..8] ‖ NodeId_j ‖ j (1) ‖ SHA-256(ct_j)
kh    = HKDF-Expand(prk, "header"  ‖ ctx, 32)
ke    = HKDF-Expand(kh,  "enc", 32)
km    = HKDF-Expand(kh,  "mac", 32)
kp    = HKDF-Expand(prk, "payload" ‖ ctx, 192)
rt    = HKDF-Expand(prk, "replay"  ‖ ctx, 32)
```

HKDF is that of RFC 5869. The quoted strings are ASCII, with no terminator and no length. `info` is the plain concatenation of the bytes shown: it is not ambiguous, because `ctx` is always 73 bytes and no label is a prefix of another. `j` is a single byte, from `0x01` to `0x04`: it is the position of the node that opens, which the node knows from the topology and does not read from the frame. `NodeId_j` is the `NodeId` of the same node. `SHA-256(ct_j)` covers all 1120 bytes.

The header encryption is *encrypt-then-MAC*: the node verifies `mac_j` in constant time before decrypting. In this document "header AEAD" refers to this construction. The fixed nonce is safe because each key encrypts a single message: each `ct` comes from a new encapsulation.

**Why not ChaCha20-Poly1305.** The Outfox proof requires that a header opens with one key only (*committing* AEAD). Poly1305 does not guarantee it. A full 32-byte HMAC-SHA256 MAC, with `ke` and `km` derived from the same `kh`, binds the key as long as SHA-256 resists collisions. It costs 16 bytes per layer. The MAC MUST NOT be truncated.

**SW-033.** Every layer MUST use a new encapsulation. Reusing `ct`, `ss` or an already sent header is forbidden, even in retransmissions.

**SW-034.** X-Wing does not report an altered ciphertext: it returns a different secret. The node MUST NOT treat decapsulation as a proof of authenticity nor modify any state before the AEAD is verified.

**SW-046.** If the result of X25519 in the decapsulation is 32 zero bytes, the node MUST discard the frame as a non-authentic one. It happens only when the last 32 bytes of `ct_j` are a low-order point: the secret would depend on ML-KEM alone. The X-Wing draft does not ask for this check, and no honest sender is affected by it. Whoever encapsulates does not repeat it: a node with a weak public key can reveal its own secret anyway.

**Constant size.** The useful header shrinks by 1192 bytes at every hop. Before forwarding, node `j` writes `Layer_{j+1}` at the start of the field and rewrites with random bytes **all** the `j · 1192` bytes that follow.

**SW-035.** The filler MUST come from a CSPRNG and be rewritten in full at every hop, including the part written by the previous node. If an honest node replaced only the bytes it freed, two colluding mixes would pass a mark to each other through it. The filler is not authenticated: an alteration there is not detected and is of no use for tagging the frame, because the next honest node erases it. The node knows which layer it is in. That is implicit in a layered topology and is not a secret.

**SW-044.** A mix discards a frame with `delay_ms` above 600,000. The limit is per hop; that of a whole route is in SW-084. Without a maximum, a few clients could occupy the pool for hours.

**Difference from Sphinx.** Classical Sphinx derives a new public element at every hop with an operation that KEMs do not have. Every node therefore needs its own ciphertext. The solution follows Outfox [OUTFOX], which has a proof in the UC model. The differences from Outfox (constant size, context in the derivation, header encryption) must be re-examined against that proof: see Q1 in §16.

### 6.3 Payload

The payload is encrypted in layers with LIONESS, a wide-block cipher: changing a single bit makes all the content random after opening.

```
inner   = zero (16) ‖ cell (11560)
payload = Enc(kp_1, Enc(kp_2, Enc(kp_3, Enc(kp_4, inner))))
```

LIONESS [LIONESS] is here the four-round Feistel network built on two primitives, with no other parameters:

- `S(k, n)`: the first `n` bytes of the ChaCha20 keystream [RFC 8439] with a 32-byte key `k`, 12-byte all-zero nonce, initial counter 0;
- `H(k, m)`: BLAKE2b [RFC 7693] of `m` with a 64-byte key `k` and 32-byte output, using the native key of BLAKE2b, not HMAC; salt and personalisation absent.

```
kp     = K1 (32) ‖ K2 (64) ‖ K3 (32) ‖ K4 (64)
block  = L (32) ‖ R (11544)

Enc:  R = R ⊕ S(L ⊕ K1, |R|)        Dec:  L = L ⊕ H(K4, R)
      L = L ⊕ H(K2, R)                    R = R ⊕ S(L ⊕ K3, |R|)
      R = R ⊕ S(L ⊕ K3, |R|)              L = L ⊕ H(K2, R)
      L = L ⊕ H(K4, R)                    R = R ⊕ S(L ⊕ K1, |R|)
```

The rounds run from top to bottom and each one uses the values updated by the previous one. The output is `L ‖ R`. The same construction, with the same split of the key, applies to the key derived from `ks` in §6.5.

Every node applies `Dec` with its own `kp`. Whoever opens the last layer verifies the 16 zero bytes in constant time and, if they do not match, discards silently:

- in a **request** (`cmd` `0x02`) it is the final edge, after its own `Dec`;
- in a **response** (`cmd` `0x03`) it is the client, after the opening of §6.5. For the gateway those bytes are still encrypted: it MUST NOT check them and delivers the payload as it is. For the client a discarded response is equivalent to a lost response (§14).

**SW-036.** No data useful for routing to the slot can be in the header. A node that tags the payload therefore also destroys `slot_id`, and the final edge has nothing to correlate beyond the loss.

A one-bit signal remains: if the first and the last node are colluding, a frame destroyed at the start and unreadable at the end confirms the route. This holds for requests: in a response the gateway cannot tell an altered payload from an intact one. It is a known limit of this family of formats [EROR]. The attack costs the loss of the frame, which the client can observe (SW-085). Delaying a frame instead of destroying it costs nothing: see L11.

### 6.4 Cell

Fixed offsets, no length field.

| Request | Length | Field |
|---:|---:|---|
| 0 | 1 | `op` |
| 1 | 3 | zero |
| 4 | 4836 | SURB |
| 4840 | 6720 | body, §8 |

| Response | Length | Field |
|---:|---:|---|
| 0 | 1 | `op` of the request with the `0x80` bit; `0x80` alone if the request is malformed (SW-037) |
| 1 | 1 | `status`: `0` OK, `1` MISS, `2` REFUSED |
| 2 | 2 | zero |
| 4 | 11556 | body, §8 |

**SW-037.** All reserved fields and the unused part of the body MUST be zero. If they are not, the mailbox answers REFUSED, without stating the cause. If `op` is unknown or bytes 1–3 are not zero, the request is malformed: the mailbox executes nothing and answers REFUSED with `0x80` as first byte, that is with `op` zero, and the body all zero. An honest client never causes this answer. A client that receives it, for any command, treats the response as malformed, that is, as lost (§14), never as a REFUSED: the rules on what follows a REFUSED, "whatever the cause" included, do not apply to it.

### 6.5 SURB

| Offset | Length | Field |
|---:|---:|---|
| 0 | 4 | `epoch` |
| 4 | 32 | first hop, an L1 mix |
| 36 | 4768 | header already built: L1, L2, L3, the client's gateway |
| 4804 | 32 | `ks`, from which the LIONESS key of the response is derived |

The responder encrypts `zero (16) ‖ cell` with the key derived from `ks`, puts in the frame the header, the `epoch` of the SURB and the first hop as `dest`, and sends it after the wait of SW-048. The `epoch` is always that of the SURB, never the responder's current one: `mac_j` covers it. Every hop applies `Dec`. The gateway reads `session_id` and `surb_id` and queues a DELIVER frame for that session. If the session is unknown or closed, it discards the response.

The client finds the keys through `surb_id` and opens the delivered payload `P`:

```
k_s     = HKDF-Expand(ks, "SigyloWire/1/surb", 192)
sent    = Enc(k_s, zero (16) ‖ cell)
P       = Dec(kp_4, Dec(kp_3, Dec(kp_2, Dec(kp_1, sent))))
inner   = Dec(k_s, Enc(kp_1, Enc(kp_2, Enc(kp_3, Enc(kp_4, P)))))
```

`sent` is the payload that leaves the responder; `kp_1` to `kp_3` belong to the mixes of the return route and `kp_4` to the return gateway. The client applies `Enc` with `kp_4` first and `kp_1` last. Then it verifies the 16 zero bytes of `inner` (§6.3); the rest is the cell. `ks` MUST be 32 uniform random bytes, new for every SURB: for this reason it is used directly as PRK, without `HKDF-Extract`.

The DELIVER frame:

| Offset | Length | Field | Value |
|---:|---:|---|---|
| 0 | 4 | `version`, `kind`, `suite`, `flags` | `01 04 01 00` |
| 4 | 4 | `epoch` | that of the MIX frame opened by the gateway; ignored by the client |
| 8 | 16 | `surb_id` | from `routing_4` |
| 24 | 16 | reserved | zero; ignored by the client |
| 40 | 4768 | `header` | random bytes from a CSPRNG; ignored by the client |
| 4808 | 11576 | `payload` | `P`, unchanged and unchecked |

**SW-038.** A SURB is valid only once: the responder uses it for a single response and keeps no copy. The client MUST delete its keys at the first DELIVER with that `surb_id`, even if it does not open, and in any case 10,800 s after the end of the epoch window. It silently discards unknown or already used `surb_id` values. The limit covers a response that arrives at the end of the window and waits for the whole queue of SW-081, about 10,470 s; the rest, about 330 s, covers the clocks.

**SW-047.** The mailbox MUST NOT execute the command nor answer if the `epoch` of the SURB differs from that of the request frame, or if its first hop is not an L1 mix in the epoch document of that epoch. The check precedes those on the cell (SW-037). Without it, a SURB could direct the mailbox's traffic to any node, or in an epoch that singles out the client.

**SW-048.** The mailbox executes the command on arrival and MUST hold each response for a random time: exponential with mean 30 s, drawn again above 120 s. The new draw happens in 1.8% of cases and brings the mean to about 28 s. The time MUST NOT depend on the command, on the outcome or on the load. Without the wait, whoever sees the links of the edge would pair request and response within milliseconds.

The wait makes the pairing harder, not impossible. In simulation, whoever sees all the links of one edge and picks the most likely response to a request is right in about 1.7% of cases with 1.5 requests per second at that mailbox (about 500 clients on 10 mailboxes), and in about 18% with 0.15 (about 50 clients). Without the wait it is right almost always. When only two candidate responses remain, the advantage (§3.1) stays about 0.55 in both cases. An attack that empties the mailbox during the wait is open (Q8).

### 6.6 Blob and padding

```
padded    = len (u16) ‖ message ‖ zeros, up to 6104 bytes
blob      = nonce (24) ‖ XChaCha20-Poly1305(k_blob, nonce, ad, padded) ‖ tag (16)
ad        = "SigyloWire/1/blob" ‖ slot_day (u32) ‖ slot_id (32)
```

**SW-039.** The padding is deterministic and canonical. Removal fails if `len > 6102` or if a padding byte is not zero. The check happens after the AEAD verification, scans all the bytes without early exit and gives a single error.

The second AEAD layer is needed because the ratchet header is in the clear: without it, the mailbox would link the slots of the same conversation. The nonce is random because a state restored from a backup can write the same slot again with the same key.

### 6.7 Processing at the node and anti-replay

The order is normative:

1. length and prefix (SW-030);
2. `dest` (SW-032) and epoch (SW-020);
3. rate limit of the link (§11.3), before any private-key operation;
4. decapsulation (SW-046), derivation, header AEAD, routing check (SW-045);
5. `check_and_insert(epoch, rt)` in a single atomic operation;
6. `Dec` of the payload and, only with `cmd` `0x02`, verification of the 16 zero bytes (§6.3);
7. wait for `delay_ms`, then forwarding or delivery.

**SW-040.** Insertion happens only after the AEAD verification, otherwise anyone could fill the set or block a legitimate frame.

**SW-041.** The set of tags is **exact**, with fixed capacity per epoch. Outcomes: `Fresh`, `Replay`, `Full`. When the set is full the frame is discarded: evicting old tags is forbidden. A Bloom filter is not allowed as the only structure, because its false positives are silent losses.

**SW-042.** Before accepting the first frame of an epoch, the node MUST durably save the number of the highest epoch ever opened. It saves it when it accepts a frame, not when the clock opens an epoch: the number is that of the highest epoch open at that moment. An epoch that opens and closes without frames leaves nothing to replay. After a restart without an intact and persistent set, it accepts only epochs later **both** than that number **and** than all those open according to the local clock (SW-020). The clock alone is not enough: if it has gone back by a few seconds, an epoch already used looks not yet open and the replay succeeds. If the saved number is missing or unreadable, the node generates new keys and waits for an epoch document to publish them.

A restart costs up to about one hour of unavailability, about three if new keys are needed. The alternative is to write the tags to disk before forwarding.

**SW-043.** Every discard is silent and identical from the outside. The node can count the causes in aggregate form, never per link or per frame.

Sizing: with a limit of 500 frames per second per node, a window of 5400 s contains 2.7 million tags, that is 86 MB of data alone. The waiting pool contains on average 500 × 60 × 16 KB, about 490 MB, but it must be sized on the worst case: with all delays at 600 s, **4.9 GB** are needed. At the same rate, the responses held by a mailbox (SW-048) take about 230 MB on average and 1 GB at worst. The downstream queue of SW-081 takes at most 200 frames, that is 3.3 MB, per connection. A node with less memory MUST lower its own rate limit in proportion.

## 7. Identity, slots and addressing

### 7.1 No global identifier

There are no permanent public addresses and no user directories. For every contact the client generates **a separate identity**: two contacts who compare what they know find nothing in common.

### 7.2 Invitation

A contact starts from a single-use invitation, delivered out of band. There are two modes: **in person**, where each reads a QR code from the other's screen, and **remote**, over an already trusted channel.

| Field | Bytes |
|---|---:|
| version `0x01`, flags | 2 |
| expiry day | 4 |
| secret `inv` | 32 |
| `auth_hash` | 32 |
| checksum (first 4 bytes of SHA-256) | 4 |

That is 74 bytes. The flags carry the mode: `0x00` remote, `0x01` in person (SW-139). The inviter's public `block`, too large for a QR, sits in a slot derived from `inv`. The E2E handshake defines it: X25519 identity key, X25519 prekey and ML-KEM key, with a fixed length and a single encoding.

```
auth_hash = SHA-256("SigyloWire/1/invite-auth" ‖ version, flags (2) ‖ expiry day (4) ‖ ra (32) ‖ block)
```

All lengths are fixed, so the concatenation is not ambiguous.

1. Alice generates `inv`, the keys of the block and 32 random bytes `ra`, and computes `auth_hash`. She deposits `ra ‖ block` in the flow `inv/A` every day until she accepts a reply or the expiry day ends, always with `n = 0`, in two replicas. After accepting, she deposits a used marker in its place (SW-147).
2. In person, Bruno at once shows the reply card and Alice scans it (SW-140).
3. Bruno reads `ra ‖ block`, verifies `auth_hash`, starts the E2E handshake and deposits the first message in the flow `inv/B`.
4. Both derive the roots of the two definitive flows and use only those for the conversation. If the invitation is remote, the contact stays pending until the safety code is confirmed (SW-143).

```
pinv        = HKDF-Extract(salt = "SigyloWire/1/invite", ikm = inv)
R[inv/A, D] = HKDF-Expand(pinv, "SigyloWire/1/flow/inv-A" ‖ D, 32)
R[inv/B, D] = HKDF-Expand(pinv, "SigyloWire/1/flow/inv-B" ‖ D, 32)
D0          = expiry day − 30
oob_secret  = inv                                        remote
oob_secret  = HKDF-Extract(salt = inv, ikm = conf)       in person
base        = HKDF-Extract(salt = oob_secret, ikm = ra ‖ flow_seed)
R[A→B, D0]  = HKDF-Expand(base, "SigyloWire/1/flow/A>B" ‖ D0, 32)
R[B→A, D0]  = HKDF-Expand(base, "SigyloWire/1/flow/B>A" ‖ D0, 32)
```

The invitation flows have no daily chain: the reader can thus compute any day until expiry. `ra` is encrypted with a key derived from `inv`. `flow_seed` comes from the handshake. `conf` is the secret of the reply card (SW-140): the slots of the invitation flows do not depend on it.

**SW-136.** The handshake receives `auth_hash` and `oob_secret` and returns `transcript_hash` and the secret `flow_seed`, 32 bytes each. The session keys, `flow_seed` and the encryption of the first message MUST depend on `oob_secret`, on `transcript_hash` and on **both** the X25519 and the ML-KEM secrets. `transcript_hash` MUST cover `auth_hash`, both identity keys, and the ephemeral key `EK_B` and ML-KEM ciphertext `ct_0`, which the replier generates anew for every handshake. In person, the replier's two X25519 key pairs exist before it has read the block (SW-140); `ct_0` never does. The exact order is fixed by the handshake specification, with vectors.

**SW-137.** `D0` MUST come from the invitation, never from the slot in which the reply is found: whoever has `inv` can redeposit the reply on another day, and the two sides would derive different roots while showing equal safety codes. Each side advances the daily chain from `D0` at once, then deletes `base`, `flow_seed` and the earlier roots: for the flow it writes, those before the current day; for the flow it reads, those of days whose blobs have expired (SW-053). The inviter starts reading B→A from the later of `D0` and the oldest day whose blobs have not expired: the replier may have written for days before the inviter reads the reply.

**SW-139.** The only valid values of the flags are `0x00` (remote) and `0x01` (in person). The replier MUST refuse any other value, and any version other than `0x01`, before reading a slot or showing a card. The mode is chosen at creation and cannot change: `auth_hash` covers it. The client MUST take an in-person invitation and its reply card only from the camera, never from a file, a link or text, and MUST NOT offer to share them. The protocol cannot verify that the two people are really facing each other: whoever photographs these codes and sends them over a channel loses what this mode guarantees.

**SW-050.** An invitation is valid for a single reply. A missing block, a wrong `auth_hash` or a missing PQ key mean no session, without fallback.

**SW-130.** The expiry day MUST be at most the day of issue + 29. An expiry day below 30 makes the invitation invalid, and is checked before computing `D0`. The replier MUST refuse the invitation if today is before `D0` or after the expiry day: `D0` thus falls at least one day before the issue, a margin for the clocks. Before using any field of the block, it MUST check that the message is exactly as long as `ra ‖ block`, recompute `auth_hash` with the version, flags and expiry day of the invitation, and compare it in constant time with the one received out of band. A wrong length or a mismatch means no session.

**SW-131.** `ra` and all the keys of the block MUST be generated for that invitation only. Until a valid reply is accepted, and at most through the expiry day, the inviter deposits the same bytes `ra ‖ block` every day, one `n` per day in two replicas. Only the message is the same: every blob has its own slot, key and nonce. After acceptance or cancellation the block goes into no new slot and SW-147 applies, but a deposit already sent is still completed, with the same bytes in the same slot (SW-088). After a REFUSED the inviter goes on with the slot of the next day. If both replicas are refused on two consecutive days, the user is warned that someone may be disturbing the invitation, and that a full mailbox gives the same result.

**SW-132.** The inviter accepts a reply in any `inv/B` slot of a day not later than the expiry day. A reply is valid if the handshake completes and, in person, if it also matches the card (SW-141). The replier runs a single handshake per invitation. To recognise it, after a restart or after closing the contact too, it MUST keep `pinv` (instead of `inv`), the expiry day and the bytes of the reply, saved in the same transaction as the session, until the end of the day after the expiry day: from then on SW-130 alone refuses the invitation. These bytes belong to the invitation, not to the session: they stay when SW-119 deletes envelope 0 from the session state. If it deposits the reply again, it MUST be the same handshake message, byte for byte: only the blob is new, and only if the slot changes. It MUST NOT use a slot of a day after the expiry day, nor begin a slot after that day: on the day after, it only completes the deposits of the slot it has already saved (SW-088). The private keys of the block MUST be deleted at the first valid reply or, without one, at the end of the day **after** the expiry day, because deposits can arrive late (SW-023). A reply that is not valid does not consume them. They MUST NOT enter a backup. A reply read later than that is lost, and a new invitation is needed.

**Contact that never answered.** After the expiry day the replier MUST keep the session, even if no deposit of the reply had an OK: a response can be lost, and the inviter may have accepted. Until the first valid message from the inviter, the client MUST show the contact as never answered. If it is pending, it ends under SW-144. If it is confirmed, as in person from the start, it has no limit: only its user closes it, with the same transaction as SW-144, and the client MUST offer this and say that, if the inviter had accepted, whatever they write from then on will not be read. The cost is declared: until the user closes it, the contact occupies a flow, and the mail written to it may go out, and be sent again within the limit of SW-077, for nobody.

**SW-138.** Saving the session and its roots, deleting the private keys of the block, `inv` and `conf`, saving the digest of the accepted reply (SW-146) and marking the invitation as consumed MUST be a single transaction, completed before anything that depends on the reply is sent, ACK_DELETE included. Of the invitation only `pinv`, the expiry day and that digest remain, until the last read of SW-146; the requests that SW-088 keeps have their own limit.

**In person: the reply card.** The replier shows it as a QR code, 69 bytes:

| Field | Bytes |
|---|---:|
| version `0x01` | 1 |
| secret `conf` | 32 |
| `SHA-256("SigyloWire/1/reply-card" ‖ IK_B ‖ EK_B)` | 32 |
| checksum: first 4 bytes of `SHA-256(preceding 65 bytes ‖ auth_hash)` | 4 |

`IK_B` and `EK_B` are the 32-byte public X25519 keys of the replier's handshake. `auth_hash` is not in the card: it lets the inviter's client recognise the card of another invitation.

**SW-140.** After checking version, flags, checksum and expiry day of an in-person invitation, and before having the block, the replier MUST generate `IK_B`, `EK_B` and `conf`, 32 random bytes, for that invitation only, and save them before showing the card. The handshake MUST use those keys. A second scan or a restart shows the same card, never a new one.

**SW-141.** The inviter MUST refuse a card with a wrong version, length or checksum. Until she has scanned one she can accept no reply, and MUST NOT read `inv/B`: a reply opened too early would be deleted by its ACK_DELETE. Afterwards she MUST accept only a reply whose `IK_B` and `EK_B` match the hash of the card and that completes the handshake with the `oob_secret` derived from `conf`. A valid but different card, scanned before a reply is accepted, MUST cancel the invitation, and the client asks to start again: the other card may come from someone who photographed the invitation, or from a reinstalled client, and the inviter cannot tell which. The client MUST save the card, or the cancellation together with what it deletes, in a single transaction, before it reports the scan to the user or reads `inv/B`: otherwise, after a crash, a different card would count as the first. Cancelling deletes the private keys of the block, `inv` and `conf`, and counts as acceptance for the activity on the invitation flows, without notices. After acceptance a different card changes nothing, but the user is told that the other card may come from someone else, and is asked to compare the safety code.

**SW-142.** `conf` and the in-person `oob_secret` MUST NOT enter a backup. The replier deletes `oob_secret` and the private halves of `IK_B` and `EK_B` in the transaction that saves the session and the reply. It keeps `conf`, and can show the card again, until the first valid message from the inviter. The inviter deletes `conf` and `oob_secret` in the transaction of SW-138. In any case all of these are deleted by the end of the day after the expiry day.

A contact born in person is confirmed from the start, on both sides: each took the code from the other's screen. The client offers the comparison of the safety code here too, without requiring it. What the card gives:

- **Whoever has only `inv`** cannot pass for the replier, not even with a quantum computer: `conf` is missing, and it never crosses the network.
- **Whoever photographed both codes, without a quantum computer**, does not have the private keys that match the hash.
- **Whoever photographed both codes and breaks X25519** can compute those keys from the replier's reply and get their own accepted first. This limit remains. Only the comparison of the safety code reveals it.

**Remote: the pending contact.** Here nothing distinguishes the real replier from whoever has read `inv`. The protocol does not prevent the impersonation: it prevents anything from being written to the impersonator before the comparison.

**SW-143.** After the handshake of a remote invitation the contact MUST be pending, on each side separately, until its user confirms the comparison (SW-134). While it is pending:

- the client MUST NOT accept, queue or send user content. The first message carries filler, the others are only of type `2`, `3` or `4` (§9.3) and never confirm a message of type `1`;
- every message received MUST be decrypted, processed and followed by ACK_DELETE exactly as for a confirmed contact (SW-061). Only the user content is held, in the encrypted local store, neither shown nor announced. It is delivered, and confirmed to the sender, after the comparison;
- slots, rates and sizes are those of any other flow. The sender's retransmissions fall under SW-086.

A pending contact is a type of its own, without the operation of writing: only the confirmation turns it into a contact that has it. No setting MUST skip this.

**SW-144.** If the user reports that the codes differ, or if at the end of day `expiry day + 15` the contact is still pending, the client MUST close it: in a single transaction it deletes the session, the roots and the queue of the definitive flows, except the requests that SW-088 keeps, and the held content, unread. What SW-132 and SW-138 keep of the invitation stays. The user is told if there was any. Nothing new is sent to the other side, and a new invitation is needed. The limit is the same for both sides, and leaves 14 days for the comparison even to an inviter who accepts at the last moment.

The code exists for the replier once it has read the block, for the inviter once she has read the reply: typically after an hour or more (§10). The call to compare it comes afterwards.

**Use by someone else.** These rules apply in both modes. The activity on the invitation flows MUST depend only on the calendar of the invitation, on the scan of the card, on acceptance or cancellation and on the outcomes of the requests: closing a contact changes nothing.

**SW-145.** The replier deposits the reply in `inv/B` with `n = 0`. A lost response or a crash is followed by the same blob in the same slot (SW-052), after the wait of SW-088. After a REFUSED for either replica, whatever the cause, it MUST deposit the same reply, in two replicas, with the next `n` up to 3, then from 0 on the next day, through the expiry day. Days that can no longer be written (SW-023) are skipped. If the slot can no longer be written and a replica has given neither OK nor REFUSED, it goes on with `n = 0` of the current day. If both replicas have answered OK, on day `slot_day + 14`, or on the first later day on which it is online, it MUST deposit the same reply again from `n = 0` of that day, if not after the expiry day: the blob lasts 15 days (SW-023), the invitation up to 30. The 15 days of SW-077 do not limit the reply: the inviter recognises it by its digest (SW-146). All this depends only on the calendar and on the responses to these deposits, and goes on whether or not the contact has answered or has been closed. It MUST NOT read `inv/B`: the mailbox would see the writer of a slot read it back.

**SW-146.** The inviter reads `inv/B` with `n` from 0 to 3, for the days not later than the expiry day that can still be written (SW-023), and each of them once more after it closes. After an absence she also reads every earlier day not read since it closed, if its blobs have not expired. An ACK_DELETE takes effect at the end of `slot_day + 2` at the earliest (SW-061, SW-062): on the day on which a slot closes, both replicas can still be read. Without an accepted reply she stops when the private keys of the block are deleted. She keeps the SHA-256 digest of the accepted reply, as opened from the blob. The client MUST give a notice if a message opened there, before or after acceptance, was refused or has a different digest. The same reply found again gives none, nor does a blob that does not open.

**SW-147.** From the day after acceptance through the expiry day, the inviter MUST deposit in `inv/A`, with `n = 0` and in two replicas, the used marker instead of `ra ‖ block`: exactly the 24 ASCII bytes `SigyloWire/1/invite-used`. The replier decides by length, before anything else: 24 bytes and equal to these is the marker, the length of `ra ‖ block` goes on to SW-130, everything else is refused. `ra ‖ block` is always longer than 1568 bytes, so neither can be read as the other. The replier MUST read `inv/A` from the current day backwards, and stop once it has a valid block. Before reading an earlier day, the replier MUST have, for each of the two replicas of the later one, a response or three lost FETCHes, repeated by the normal rotation of reads (SW-083, SW-088), without a timer. An old block could otherwise hide the marker; without a limit, one unreachable mailbox could block the contact. After three losses the marker may be missed: it is only a notice (SW-148). Whoever finds the marker is told that the invitation is no longer valid and that, if it was meant for them, they should tell the inviter. On the day of acceptance the block may still be there, because a slot is written only once, and those of earlier days stay readable until they are deleted or expire.

**SW-148.** A notice, marker included, MUST NOT change any state: it closes, confirms and consumes nothing, and a valid block found in another slot still starts the handshake. The inviter's notice MUST say that `inv` has leaked or that someone tried the invitation again, not that the contact is false: if the codes matched, or the card was scanned in person, the contact stays. Whoever has `inv` can forge notices, or suppress them with ACK_DELETE; a mailbox can suppress them by hiding a blob. Their absence proves nothing, and the client MUST NOT present it as a guarantee.

**Why no signature.** The block carries none, neither classical nor ML-DSA. Signatures serve to authenticate prekeys that change after the contact has received the identity key. Here the invitation is single-use and the hash already fixes every byte: an ML-DSA-65 signature would stop the same adversary. It would cost 5261 more bytes (public key 1952, signature 3309), therefore a second `n` per day, and would leave evidence that the replier can show to third parties.

**What the invitation must guarantee.** Secrecy and authenticity are two distinct properties of the out-of-band channel:

- **`inv` read by others.** They cannot impersonate the inviter: they would need another block with the same `auth_hash`, or the private ML-KEM key. If the invitation is remote, they can reply before the real replier and take their place until the comparison. They can block the contact, by occupying the slots of the invitation flows or deleting their blobs with ACK_DELETE. They see the days on which the inviter deposits and the reply appears, that the block and the reply were collected and, if this happened from `slot_day + 2` on, about when (SW-061, L4); whoever has their own reply accepted learns about when in any case (SW-078); from the marker they learn that the invitation was used. Nothing in v0.1 hides this.
- **Invitation replaced.** Everything in this section fails: the replier authenticates the block of whoever replaced it. Only the comparison of the safety code can reveal it.

**Safety code.** Both sides derive it from `transcript_hash` and show it as 60 decimal digits:

```
t        = HKDF-Expand(transcript_hash, "SigyloWire/1/safety-code", 60)
group_i  = (t[5i .. 5i+5] as a big-endian integer) mod 100000        i = 0 … 11
code     = group_0 … group_11, each with 5 digits, leading zeros included
```

`transcript_hash` is used directly as PRK. The code is not a secret. The remainder is not perfectly uniform: a group is more likely than 1 in 100,000 by a factor of at most 1 + 10⁻⁷, a loss of less than 10⁻⁵ bits over the whole code.

Sixty digits are worth 199 bits. Whoever stands between the two contacts must make two different transcripts give the same code. The replier's one contains `EK_B` and `ct_0`, fresh and not chosen by the attacker, so finding any two equal codes is not enough: a given one must be hit. If the attacker commits to its reply first, it succeeds once in 10⁶⁰. If it knows the replier's code first, it can try many replies offline: about 2¹⁹⁹ attempts, or 2¹⁰⁰ sequential steps with Grover's algorithm. Fewer digits would lower exactly this second figure: with 30 it would be 2⁵⁰. The same holds for whoever compares only some of them.

**SW-133.** The safety code MUST be derived from `transcript_hash` as above, and MUST NOT cover only the identity keys. A9 with `inv` can hold back Bruno's reply, compute the private key of his X25519 identity and reply first with that same identity. Alice and Bruno would then see the same identity keys, but in two different exchanges. `EK_B` and `ct_0` make the two codes differ. Whoever copied both would not know the ML-KEM secret, and could not complete the handshake.

**SW-134.** The client MUST offer the comparison of all 60 digits. For a contact born from a remote invitation it is mandatory: on each side the contact is shown as pending, and cannot be written to (SW-143), until its user confirms the comparison for that session. The comparison is made in person or on a channel where the contact is recognisable, never inside the conversation being verified. The client cannot know whether it was really made: whoever confirms without comparing may be writing to an impersonator who has `inv`, even one without a quantum computer.

**SW-135.** After a restore from backup, a contact is reopened only with a new invitation, issued by the restored side and delivered out of band. No message of an existing flow can carry a block. When the other side accepts the invitation, it MUST close the old session and abandon the old flows at once. Until then, whoever stole the backup can still use the old session, if its state was in the backup, and the old flows. The new session has a new safety code, and nothing carries over from the old confirmation: the new contact is pending or confirmed according to the mode of the new invitation. Closing the sessions on the restored side is SW-075. The restore also cancels the open invitations, without notices (SW-141), and closes the pending contacts as in SW-144.

The existing flow would not do. Its roots are in the backup, so a block found there could come from whoever stole it. And after a RESEED (§7.4) later than the backup, the restored roots are no longer those that the contact uses.

### 7.3 Slot derivation

For every flow, day `D`, counter `n` that restarts from 0 every day, and mailbox `M`:

```
R[D+1]            = HKDF-Expand(R[D], "SigyloWire/1/next-day", 32)
seed              = HKDF-Expand(R[D], "SigyloWire/1/place" ‖ D ‖ n, 32)
w ‖ d ‖ k_blob    = HKDF-Expand(R[D], "SigyloWire/1/slot" ‖ D ‖ n ‖ NodeId_M, 96)
hw                = SHA-256("SigyloWire/1/hw" ‖ w)
hd                = SHA-256("SigyloWire/1/hd" ‖ d)
slot_id           = SHA-256("SigyloWire/1/slot-id" ‖ D ‖ hw ‖ hd)
```

`D` and `n` are `u32`.

- **FETCH** shows only `slot_id`: the reader does not reveal how to write.
- **DEPOSIT** reveals `w` and `hd`. The mailbox recomputes `slot_id`.
- **ACK_DELETE** reveals `d` and `hw`. The mailbox recomputes `slot_id`.

**SW-054.** In both commands the mailbox MUST recompute `slot_id` with the `slot_day` of the body as `D`. Another day thus names another slot. Otherwise a contact could declare today for a slot of an earlier day: write it outside its days, keep it beyond its expiry, or write it again after its mark has expired.

No signatures are needed, which in PQ form would take thousands of bytes: security depends only on SHA-256 and HKDF. Slots of different days, counters and mailboxes are indistinguishable from independent random values.

**Placement.** The two replicas sit in the two mailboxes with the highest `SHA-256(seed ‖ NodeId_M)` score among those of day `D`. The seed is secret, so nobody can choose to host a specific slot.

**SW-051.** The two replicas MUST have different `slot_id`, key and nonce and be sent at independent times. Two colluding mailboxes thus cannot recognise the copies of the same message from their content.

**SW-052.** A slot is written only once. The sender MUST save blob and ratchet state to disk, in a single transaction, before the first send, and always retransmit the same blob bytes to the same mailbox, in a new frame.

**SW-053.** The sender deletes `R[D]` 12 hours after the end of `D`. The recipient keeps it until the blobs of that day expire.

### 7.4 Rotation and recovery

The daily chain protects the past. To recover after a compromise, each direction renews the root at least every 7 days:

1. the sender sends RESEED, with 32 random bytes `x` and an activation day `D*` at least 3 days away;
2. if it receives the E2E confirmation before `D*`, from that day it uses `R*[D*] = HKDF-Extract(salt = R[D*], ikm = x)`; otherwise it continues with the old root and tries again;
3. the recipient, from `D*`, reads both variants until it finds a valid one, then deletes the other.

Step 3 is needed because the recipient cannot know whether its own confirmation has arrived.

### 7.5 Out of scope in v0.1

Groups, multiple devices for the same user and public addresses open to anyone. Groups require separate read-only rights, like those of BACAP [PIGEONHOLE]. A public address reopens the problem of spam and that of slot saturation.

## 8. Commands

Every command is a cell inside a frame, and every request carries a SURB and receives a response, except in the case of SW-047. From the outside they are all the same. The final mailbox does see `op`.

### 8.1 DEPOSIT (`0x01`)

| Body | Length | Field |
|---:|---:|---|
| 0 | 4 | `slot_day` |
| 4 | 32 | `w` |
| 36 | 32 | `hd` |
| 68 | 354 | token, §11.1 |
| 422 | 32 | proof of work: nonce (16) ‖ solution (16) |
| 454 | 2 | zero |
| 456 | 6144 | blob |
| 6600 | 120 | zero |

**SW-065.** The mailbox MUST check in this order: reserved fields, slot, day, proof of work, token validity (signature, key, context), token already spent, free space. If the slot is not free, the slot alone decides: neither the day, nor the token, nor a full mailbox changes the outcome. Otherwise, whoever repeats a DEPOSIT after a lost response could receive REFUSED for a blob already written, for example when the repeat crosses the last midnight of SW-023. The check on the spent token is in the same transaction as the write.

This tells nobody anything new. The same blob always gets OK, before and after the deletion. Another blob changes from REFUSED to OK at the midnight at which FETCH changes from OK to MISS. Unlike FETCH, a DEPOSIT also tells a deleted slot from one never written, but it needs `w`: only the two contacts can ask, or whoever has `inv` on an invitation flow (L10).

| Condition | Outcome | Effect |
|---|---|---|
| free slot, unspent token | OK | writes the blob and consumes the token, together |
| free slot, token already spent | REFUSED | none |
| slot occupied by the same blob, on any day before it expires, even in a full mailbox | OK | none, the token is not consumed |
| slot occupied by another blob | REFUSED | none |
| deleted slot | OK | none: the blob is discarded |
| reserved fields not zero; or free slot, and failed check or full mailbox | REFUSED | none |

OK means "written in that mailbox", not "delivered".

### 8.2 FETCH (`0x02`)

Body: `slot_id` (32), then zero. OK response: blob (6144) at offset 0, then zero. MISS response: all zero.

**SW-060.** A request contains a single slot. Several slots together would reveal that they belong to the same client. FETCH modifies nothing.

### 8.3 ACK_DELETE (`0x03`)

| Body | Length | Field |
|---:|---:|---|
| 0 | 4 | `slot_day` |
| 4 | 32 | `d` |
| 36 | 32 | `hw` |
| 68 | 6652 | zero |

**SW-061.** After every blob **received and opened successfully**, on real and dummy flows, the client sends an ACK_DELETE to each of the two replicas, each after its own delay, uniform between 1 and 24 hours, at the first read instant (§10) that SW-088 leaves free for it. The delay MUST start at the opening of the blob or at the start of day `slot_day + 2`, whichever is later: from that day no mailbox writes the slot any more (SW-023), and the hour of minimum delay covers the clocks. An earlier ACK_DELETE would tell its hour to a contact who deposits one replica only. The other mailbox answers OK and saves nothing; the contact deposits there later, and after midnight the blob is still readable only if the ACK_DELETE came first. A shorter delay would tell a colluding mailbox which windows did not hit the reader (L11). It never sends it after a MISS or a blob that does not open. Each scheduled ACK_DELETE MUST be saved in the same transaction as what the opened blob changed, with only its instant, the `slot_day`, the `DeleteCap` and the mailbox: it needs no session key, root or `inv`. SW-088 says when it ends.

An ACK after empty reads too would hide nothing, because the mailbox already knows the outcome of every FETCH, and it could delete a blob that arrived in the meantime and was never read. The hash of the blob inside the request would avoid that case, but would prevent deleting the second replica: the client has not read it and, by SW-051, its bytes are different.

In SW-061, SW-088 and SW-089 "opened" means that the blob layer (§6.6) verifies, whatever the E2E session answers: when the session refuses the envelope (SW-124) nothing else changes, but the ACK_DELETE MUST be scheduled and saved all the same. If the local save fails there MUST be no ACK_DELETE, otherwise a valid message would be lost, and the slot counts as not read yet.

**SW-062.** Deletion takes effect at the following UTC midnight. Until then FETCH and DEPOSIT answer as before. Whoever wrote a slot can in fact read it back: with an immediate deletion, the change from OK to MISS would tell them at what time the contact collected the mail. What remains visible is in L4.

The mailbox keeps a 32-byte mark for deleted slots until expiry, so an old DEPOSIT does not bring them back to life. For a slot never written it answers OK and **saves nothing**: otherwise, without paying a token, one could fill the memory.

ACK_DELETE frees space, but not at once: with SW-061 a blob collected promptly stays about 2.5 days instead of 1, that is about 7.4 MB per online client over all the mailboxes instead of 3 *(estimate)*. It is not a guarantee of deletion: a curious mailbox can keep a copy. The **confirmation of receipt** between people is something else, it travels in the E2E content (§9.3).

### 8.4 EPOCH_SYNC (`0x04`)

The body is zero. The response contains `epoch` (4) and the SHA-256 of the epoch document (32) that the mailbox is using.

**SW-063.** The client MUST run EPOCH_SYNC at least every 6 hours towards a mailbox chosen at random, through the mixnet. Since the mailbox does not know who is asking, a gateway that serves a different or old document to a single user is discovered. If the hashes differ for the same epoch, the hash alone proves nothing: a mailbox can lie. The client queries two more mailboxes of different operators and downloads the document from the other gateway too, meanwhile continuing to send at the same rate. It stops sending **only** if it obtains two different documents for the same epoch, each with 4 valid signatures. In that case it keeps them and warns the user. If only the hash mismatch remains, it reports it without stopping.

### 8.5 DIR frame

The document is needed to build the first route, so it arrives from the gateway over the TLS link. It is not a secret and it is signed.

| Offset in the frame | Length | Field |
|---:|---:|---|
| 40 | 1 | `op`: `1` GET, `2` PART, `3` TOKEN_REQ, `4` TOKEN_RESP |
| 41 | 3 | zero |
| 44 | 2 | `part` |
| 46 | 2 | `total` |
| 48 | 4 | useful bytes in this part |
| 52 | 16332 | data, then zeros |

**SW-064.** `total` cannot exceed 256 and must stay the same across parts. A document with a wrong hash or wrong signatures is discarded in full. All clients download the same parts, with the same number of frames.

## 9. E2E cryptography

### 9.1 Choice

**A handshake and a ratchet of our own**, defined in [RFC 0003](0003-e2e-session.md). They follow the public specifications of Signal: a handshake in the shape of PQXDH, then a Double Ratchet whose root step mixes X25519 and ML-KEM-1024. The primitives come from libraries (§13).

The reason is independence: Pietrangelo, the project owner, decided that the protocol must not depend on another project's protocol library. The fixed-size blob also allows a simpler design than Signal's: a whole ML-KEM key or ciphertext fits in every message.

**The price is that nobody has audited it.** The composition is ours, and no published proof covers it. It requires an external cryptographic review before any real use.

| Alternative | Why not |
|---|---|
| libsignal v0.110.0 | PQXDH and Triple Ratchet, in use in Signal: the most tested choice. But Signal states that use outside its own products is not supported, and the library is not on crates.io: it would be a git dependency pinned to a revision |
| vodozemac 0.12.0 | Verified by third parties in 2022 and on crates.io, but X25519 only: it does not meet the PQ requirement |
| MLS (OpenMLS) | Requires a common order of group changes, hard with blind mailboxes. To be reconsidered for groups |

**SW-070.** Sessions without the PQ component MUST be refused, at start and afterwards. No version or suite negotiation exists that could remove it.

### 9.2 Sizes

The E2E plaintext is always **4096 bytes**, and the encrypted message, the envelope of [RFC 0003, §6](0003-e2e-session.md#6-envelope), always **5840**. The first message is like the others.

| | Bytes |
|---|---:|
| Envelope | 5840 |
| Available in the blob | 6102 |
| Margin | 262 |

They are sums of fixed fields, not measurements.

**SW-071.** An encrypted message of any length other than 5840 bytes is a local error, before sending.

### 9.3 Content

| Offset | Length | Field |
|---:|---:|---|
| 0 | 1 | type: `1` mail, `2` RESEED, `3` confirmations only, `4` filler |
| 1 | 1 | fragment index |
| 2 | 1 | number of fragments: 1, 2, 4, 8, 16, 32 or 64 |
| 3 | 1 | number of confirmations, 0–8 |
| 4 | 4 | total length of the message |
| 8 | 16 | random `msg_id` |
| 24 | 8 | zero |
| 32 | 128 | up to 8 confirmed `msg_id` values |
| 160 | 3936 | data, then zeros |

**SW-072.** The number of fragments is rounded up to the next class, with all-zero fragments. Each fragment is a separate ratchet message and occupies a separate slot.

The maximum is 64 × 3936 = 251,904 bytes, about 246 KiB.

**SW-073.** Reassembly accepts at most 8 incomplete messages per contact, checks `length ≤ fragments × 3936` before allocating and abandons an incomplete message 15 days after the last fragment received for it, copies included: a copy that comes late (SW-077) must be able to complete it.

**SW-077. Sending again.** `L` is the day in which the last fragment of a message had its first slot. A message of type `1` is sent again in two cases only, always with the same `msg_id`:

- a fragment whose slot has had no OK from either mailbox 12 hours after the end of its day is sent again in a new slot of the current day;
- a message still without confirmation on day `L + 12`, or on the first later day on which the client is online, is sent again whole, once.

Every copy is encrypted again, as a new message of the session (SW-119): the session of the recipient accepts it, and the `msg_id` reveals it. While the step is full, copies wait like new mail. An envelope that SW-119 deposits again is not a copy: it follows its own rule, without the limits given here, and a session that already has it refuses it as a duplicate, without a confirmation.

No copy takes a slot of a day after `L + 15`: then the client stops and tells the user that no confirmation has come. Copies go before new mail, but while new mail waits they take at most 16 of the 32 daily slots of SW-086: a copy of 64 fragments fits in the four days. What does not fit is not sent again. An OK does not prove that the blob is still there, and a missing confirmation usually means that the recipient is away: sending again every day would fill the flow with copies. The price is that a message lost after an OK arrives 12 days late (L14). Copies leave at the usual deposit instants (SW-080), so nothing changes outside.

The recipient MUST keep the `msg_id` of a complete message for 31 days after completing it, and in any case while its content is held (SW-143). It drops every further copy, and confirms it like the first. No message can be complete before day `L`, except for the clocks, and the last copy can be read until the start of day `L + 30`: 31 days cover it. They do not cover an envelope that SW-119 deposits again later still: if it holds the copy of a one-fragment message completed more than 31 days before, and the session never had that envelope, the message is delivered twice ([RFC 0003, §12](0003-e2e-session.md#12-known-limits)).

RESEED has its own rule (§7.4), and so has the reply to an invitation, which SW-145 may send again after these 15 days. Messages of type `3` and `4` are not sent again, except for the one of SW-078.

**SW-078. First confirmation.** The transaction in which the inviter accepts a reply (SW-138) MUST also queue, in the definitive flow, a message of type `3` that confirms the first message of the replier, in both modes. The replier confirms it, and until then SW-077 applies to it; other messages of type `3` are never confirmed, so the exchange ends there. If it is never confirmed, the user is not told. Without it an inviter with nothing to write would look like one who never answered (SW-132). It says nothing about held mail, but its arrival tells the replier, or whoever took their place, about when the reply was accepted (L4). A pending contact sends it too, because the first message is then filler (SW-143). It leaves at a usual deposit instant, in the place of a dummy deposit.

"Forwarding" a mail to another contact is a new message, encrypted from scratch. It does not carry over `msg_id` or other identifiers of the original.

### 9.4 What is really obtained

- **Forward secrecy.** Used keys are deleted. A message that has not arrived yet, however, leaves its own key in memory for up to 16 days.
- **Recovery after compromise.** It requires that **both** write. If the other never replies, there is no recovery. How many steps it takes depends on the side and on the adversary: the table is in [RFC 0003, §11](0003-e2e-session.md#11-claims). It holds against those who only listen after copying the state.
- **Addresses.** Whoever copies the device obtains the roots of the days still readable and can recognise those slots. Until a RESEED heals the flow they can also read the headers of the envelopes. A RESEED heals only if it is sent in a step that has already recovered (previous point): otherwise the copy of the state also reads `x`. With both writing, that takes about 10 days from the recovery of the step; if the other side never writes, it never happens. After a contact is closed the roots are gone, but the scheduled ACK_DELETEs still name the slots opened in the last days, until they are done (SW-061, SW-088).
- **Authentication.** It comes from the invitation and is described in §7.2: `auth_hash` authenticates the inviter, the reply card authenticates the replier in person, the comparison of the safety code at a distance. The out-of-band secrets enter the handshake as `oob_secret`: `inv` for a remote invitation, `inv` and `conf` for an in-person one. They add to the hybrid secret: without them nobody completes the handshake, not even A9.

**SW-074.** Skipped keys MUST have a limit, verified **before** deriving them, and MUST expire. The values are in SW-116, SW-126 and SW-127.

**SW-075.** Session state MUST NOT enter a backup. A restore from backup MUST close the E2E sessions and open new ones. The client MUST NOT resume a restored ratchet.

**SW-076.** Keys and plaintexts are wiped when they are no longer needed. Local persistence is encrypted with a key derived from the passphrase or from the system keychain.

## 10. Cover traffic

The client emits frames with two equal and independent Poisson processes, one per gateway. The rate never depends on activity. At each tick it chooses the type, then a flow whose mailbox is allowed for that gateway (SW-013). The rates below are totals over the two gateways:

| Type | Mean rate | Per day | Content |
|---|---|---:|---|
| Deposit | 1 every 180 s | 480 | A DEPOSIT from the queue. If there is none, a deposit on a dummy flow |
| Read | 1 every 40 s | 2160 | FETCH, by the rotation of SW-083, ACK_DELETE or EPOCH_SYNC |
| **Total** | 1 every 32.7 s | **2640** | **43 MB upstream, 54 MB downstream** |

**SW-080.** The choice of the type and the sending instants MUST NOT depend on the presence of mail, on the queue or on the use of the interface. No user action can cause an immediate send.

**SW-081.** Each gateway sends the client a frame at fixed intervals, 1.25 times more often than the mean upstream rate: one every 52 s or so. It uses PAD if it has no waiting responses. The margin is needed because every request generates a response: at equal rates the queue would grow without limit. The queue adds about 2.6 minutes on average *(estimate)* and has a maximum of 200 frames per connection, beyond which the new one is discarded.

**SW-087.** DIR frames have their own instants, the same for all clients and fixed by the epoch document. They MUST NOT take the places of the two upstream processes nor those of the downstream.

The local observer thus sees two streams that do not depend on activity.

**SW-082. Dummy reads.** The client maintains a number of flows rounded to 32, 64, 128 or 256. Those in excess are dummies: it writes them itself, through the mixnet, and reads them like the others. Reading random slots never written would not be enough, because the mailbox would recognise them from the absence of mail.

**SW-083.** The client visits the flows in random order in rotation, without giving priority to real contacts nor to active ones. In each flow it reads the next expected counter with probability 3/4 and one of the following three with probability 1/4. The counter is one of a day that SW-089 has not closed yet: the current day with probability 3/4, otherwise the previous one. Until 01:00 the day before those is open too, and the two earlier days have probability 1/8 each. What these reads leave behind is collected by the closing reads. The same rules apply to dummy flows.

**SW-089. Holes and closing reads.** One OK, from either mailbox, confirms a slot for the limit of 3 positions of §14: if both were needed, one unreachable mailbox would stop the flow. A mailbox that says OK and discards the blob can thus leave a hole, when the other replica is missing too.

Until 01:00 of day `slot_day + 2`, on the client's clock, a day is read with SW-083 only, and the next counter is the first one not opened. A lost response changes nothing: it is not counted and excludes no replica. After that instant the client **closes** the day. No DEPOSIT can fill a slot any more (SW-023): even with a client 120 s fast, 58 minutes are left for a mailbox that is behind.

To close a day, the client MUST walk its counters upward from the first one not opened, skipping those already opened when it reaches them. For each of the others it sends one FETCH to each of the two replicas, through different gateways: which replica goes through which gateway is drawn at random among the ways that SW-013 allows, before either leaves. If one operator runs both mailboxes and one of the gateways, only the other gateway is left: both FETCHes use it, in random order, on two different visits. Each gateway goes up the counters at its own visits, without waiting for the other. A closing FETCH MUST be recorded before it leaves and MUST NOT be repeated, whatever the response: OK, MISS, REFUSED, malformed, a blob that does not open, or none. The other one leaves even if the first brought the blob, and the walk takes the outcome of a FETCH into account 40 minutes after sending it (SW-085), not before: if it waited for the response, the instant of the next FETCH would tell the other mailbox whether that response was lost. The walk ends after four counters in a row that gave no blob, or after the last of the 32 counters of the day (SW-086). A counter already opened is not one of the four, and the count starts again after it. The day is then finished and is never read again; a blob that still arrives later is opened all the same.

A loss, or a loss warning of SW-085 about a gateway, both or a mailbox, MUST NOT pause the closing reads, move them to the other gateway or change their probability: it acts on them only through the repeats of SW-088. Otherwise whoever causes the losses would choose when they leave, and a colluding mailbox would see it (L11). The price is in L14.

A gateway is unreachable while the client has no TLS connection to it and can open none. The client MUST NOT infer it from losses or warnings, or two gateways that discard could pause the closing reads. These wait only while **both** gateways are unreachable: the client is then offline, nothing leaves and nothing counts as sent.

While one gateway is unreachable its visits go on without sending, and a closing FETCH that would leave at one of them counts as sent and lost: this looks like a gateway that discards everything, and a FETCH that waited would give away the return of the connection (L11). The same holds if the gateway has been replaced (SW-011) by one that SW-013 forbids for that mailbox.

When a visit to a flow finds days with a closing FETCH ready to leave through its gateway, it uses the visit for the oldest of them with probability 1/2, otherwise for the ordinary reads. An empty day takes 8 closing FETCHes. How many reads there are for this is in L16.

These rules are the same for dummy flows. They do not apply to the invitation flows, which have their own (SW-146, SW-147). What they do not cover is L14.

**SW-084. Delays.** For each mix, the delay is exponential with mean 60 s, chosen by the sender. If the sum of the three delays of one route exceeds 540 s, all of them are drawn again. It happens in 0.62% of cases *(estimate)*. The way in and the way back are two routes, each with its own limit.

**SW-085. Loops and losses.** There is no loop frame: every request, with its response, is a loop that the client sends to itself. The client MUST measure loss and latency of **all** responses, per gateway and per mailbox. A response is lost if it has not arrived 40 minutes after the request was sent, or if it does not open or is malformed (§14). The epoch document sets three thresholds: loss in a burst, loss among the requests sent in an hour, and latency. If one is exceeded, the client warns of a possible attack and MUST NOT change the sending rate. The thresholds MUST allow for the small number of requests that one mailbox receives in an hour: a few lost responses there prove little.

The burst threshold counts the losses of a single gateway in a short window. It MUST be low enough for a single round of the discards of L11 to exceed it: about 8 responses lost in about 9 minutes *(estimate)*, which the hourly loss dilutes. The client knows only when it sent the requests, and those hit by one round were sent over more than 9 minutes: the window must allow for this. The initial hourly threshold is 30%, against sustained losses. The burst threshold, its window and the latency threshold come from the simulator (Q3), which also measures the false warnings, for example after a closed connection (SW-015). A gateway that discards fewer responses can stay below every threshold: the warning does not prevent the attack. Even a persistent anomaly only warns the user and MUST NOT change the gateway: whoever causes losses could otherwise push the client from one gateway to the next until it reaches their own.

**SW-088. Retries.** A DEPOSIT, ACK_DELETE or EPOCH_SYNC without a response is repeated at the first instant of its type, on a gateway allowed by SW-013, after a delay from the send, uniform between 40 and 120 minutes. It is a new frame with a new SURB; a DEPOSIT keeps its body, that is the same blob and the same token (SW-052). The keys of the earlier SURB stay until the limit of SW-038, so a late response remains valid and does no harm. An OK is final, in whichever order the responses arrive: a REFUSED for the same command on the same slot has no effect, before or after it. A REFUSED ends the repeats, on every flow: if they went on only while the contact is open, they would reveal its closure. The other replica is enough; if that is refused too, the deposit is one without an OK (SW-077). For a refused invitation deposit see SW-131 and SW-145. Once a blob of a slot has been opened, later responses to a FETCH for that slot, from either replica, change nothing and schedule no other ACK_DELETE; the invitation flows, read again on purpose, follow SW-146 and SW-147. A lost FETCH has no timer: the rotation of SW-083 reads that counter again, as it does after a MISS, and a closing FETCH (SW-089) is never repeated. For `inv/A`, SW-147 says when the replier may go on to an earlier day.

An EPOCH_SYNC, repeats included, and the first send of an ACK_DELETE leave without a draw. A repeat of an ACK_DELETE MUST leave only at a read instant marked by a draw, made for every read instant with probability 1/20 and independently of what is due. If several can leave, one is chosen at random; if a first send or an EPOCH_SYNC is due, that goes instead. Of several due at the same read instant, an EPOCH_SYNC goes first, then the first sends in the order in which they became due; the others take the next instants. An EPOCH_SYNC, with the queries that SW-063 adds to it, is no longer repeated once the next one has left. Without these limits, one mailbox that never answers would fill the reads with repeats.

Closing a contact, abandoning its flows, accepting or cancelling an invitation and deleting keys MUST NOT stop or change an ACK_DELETE already scheduled (SW-061) or a DEPOSIT already sent, of which only the body, the mailbox, the instant and the pending SURB keys (SW-038) remain. Otherwise a mailbox that never saw the deletion, or a repetition, could recognise the closure. Each is wiped at its first OK or REFUSED and, without one, when it no longer serves: the DEPOSIT at the end of the day after `slot_day`, the ACK_DELETE when the blob expires (SW-023), even if it never left. After a restore from backup this holds only for the requests that the backup contains: for the others nothing is promised.

**Latency** *(estimate)*. Waiting to be sent about 3 minutes, mean transit 3 minutes, then the recipient has to get round to reading that flow: with 32 flows, each flow is visited every 25–40 minutes. Three ordinary visits out of four read the current day (SW-083). A short message typically arrives in **about an hour**, and nine times out of ten within three hours, with both clients online. The worst case is a message deposited in the last ten minutes before midnight, whose day soon gets only one ordinary visit out of four: typically about four hours, sometimes more than ten *(simulation of the reads, 32 flows)*. With 32 flows, each receives about 52 FETCH per day, because about 480 of the 2160 reads are ACK_DELETE and 4 are EPOCH_SYNC, and each read collects at most one blob: a message of 64 fragments therefore takes **two days**. With 32 flows and 7.5 slots written per flow and day, closing a day (SW-089) takes about 10 hours. After 7 days offline the missed days are closed in time, and 0.02% of the blobs that were still in a mailbox at the return expire unread. After 14 days it is about 3%, because most days reach their expiry before they are closed; what they hold arrives with the copy of SW-077 *(simulation of the client alone, 1% of responses lost and 1% of replicas missing)*.

**SW-086.** The sender writes at most 32 slots per day per flow, about 126 KB. The other reads serve for the previous days and for empty slots. Beyond that pace the recipient would stay behind until the blobs expire. With 64 flows or more it stays behind at that pace too (L16).

A profile four times faster costs four times the bandwidth. The profile is visible to the gateway, so profiles MUST be few and defined by the epoch document. v0.1 has one.

**Alternative considered: PIR.** Private information retrieval would also hide from the mailbox which slot is read. It costs computation proportional to the whole store for every read. To be reconsidered if the simulator showed that the correlation between slots is too high.

## 11. Anti-spam and DoS

No phone number, identity document or account. Two mechanisms, both verified by the mailbox before writing.

### 11.1 Blind tokens

Privacy Pass [RFC9578] type `0x0002`, 2048-bit RSA blind signatures [RFC9474]. It takes 354 bytes. The redemption context is `SHA-256("SigyloWire/1/redeem" ‖ slot_day ‖ NodeId of the mailbox)`: each token is valid in a single mailbox and on a single day, so the double-use check is local.

**SW-090.** There is a single issuance key per day for the whole network, published in the epoch document. The client refuses tokens signed with any other key. A different key per user, or per gateway, would make the client traceable.

**SW-091.** Every client collects every day, for the day after, the same quantity, even if it does not use it. With `N` mailboxes: `ceil(1.5 · 480 / N) + 2` tokens per mailbox. If those of one mailbox run out, the deposit waits.

The issuer decides who can collect: with an invitation code released by a user or by an operator, or with a longer proof of work, once a day. It knows who collects the tokens, but cannot link them to their use.

### 11.2 Proof of work

Every DEPOSIT has room for an Equi-X solution, bound to `slot_day ‖ NodeId ‖ w ‖ SHA-256(blob)` and therefore not reusable. The difficulty is in the epoch document and starts from zero. If the tokens were forged, the difficulty is raised **without changing the format**.

### 11.3 Limits

**SW-092.** For a gateway, "client" means a TLS connection: it has no other way of recognising it. Every connection starts with **zero credit**, earns one frame at the rate of the profile and accumulates at most 60. The gateway limits simultaneous connections and new ones per IP prefix (/32 IPv4, /56 IPv6), with a separate, overall quota for Tor exit addresses. It divides its own capacity towards the L1 mixes equally among the active connections. Reconnecting therefore gives no advantage.

**SW-094.** Every node has a rate limit per link, applied before decapsulation, and assigns each incoming link a quota of the pool.

**SW-093.** When the pool, replay set or store is full, the new is refused. The old is never evicted, otherwise by filling a node one could delete other people's messages.

There is no amplification: each frame corresponds to at most one of the same size.

### 11.4 Comparison

| Mechanism | For | Against | v0.1 |
|---|---|---|---|
| RSA blind tokens | Standard, verifiable by every mailbox, anonymous even against a quantum adversary | Forgeable by a quantum adversary. A central issuer | Yes |
| VOPRF (type `0x0001`) | Smaller and faster | Verifiable only by the issuer | No |
| ARC, ACT | Several uses per credential | Expired IETF drafts, outside active work | No |
| Proof of work | No issuer, security based on hashes | Penalises phones, favours botnets | Reserve |
| PQ credentials | They would solve forgeability | Recent research, see §12 | No |
| Money deposit | Real cost for abusers | Payment traces, excludes people | No |

**Who blocks an unwanted contact?** The recipient, by ceasing to read that flow. No stranger can write to them, because a stranger does not know the roots.

## 12. Post-quantum status

| Component | Construction | Confidentiality against recording today | Resistance to an active quantum adversary |
|---|---|---|---|
| E2E content | Handshake and ratchet of RFC 0003, X25519 + ML-KEM-1024. Ours, not audited | Yes | Confidentiality: yes, between the two who completed the handshake. Authentication: the inviter yes, through `auth_hash`; the replier in person through the reply card and `conf`, at a distance only through the safety code (§7.2) |
| Slots and blobs | SHA-256, HKDF, XChaCha20-Poly1305 | Yes | Yes |
| Mixnet layers | X-Wing: X25519 + ML-KEM-768 | Yes | Yes |
| Layered payload | LIONESS with keys from X-Wing | Yes | Yes |
| Links | TLS 1.3, X25519MLKEM768, ML-DSA-65 certificates | Yes | Yes |
| Epoch document | Ed25519 **and** ML-DSA-65 | Not needed | Yes |
| Token: anonymity | Blind RSA | Yes, unconditional | Yes, unconditional |
| **Token: unforgeability** | Blind RSA | Not needed | **No** |
| Proof of work | Equi-X, based on hashes | Not needed | Yes, with loss of margin |

Two parts are not PQ:

- **Unforgeability of the tokens.** Whoever broke it could **send spam**, not read messages nor identify people. The defence is to raise the proof of work.
- **Authentication of the replier.** Their identity key is X25519 only, and nothing in the invitation fixes it. With a remote invitation, whoever has `inv` can **impersonate the replier**, even without a quantum computer. They receive no user content before the comparison of the safety code (SW-143), provided the user really makes it. The comparison holds against A9 too, because it covers the whole exchange (SW-133). With an in-person invitation the reply card fixes that key and adds a secret, `conf`: whoever has only `inv` fails, even A9. A9 succeeds if it has photographed both codes (SW-141). Without `inv` they can neither compute the slots of the invitation nor derive the roots of the flows (§7.2).

The inviter, instead, is authenticated by `auth_hash`. Against A9, even with `inv`, the claim is: the inviter cannot be impersonated and what the replier sends cannot be read. It assumes the second-preimage resistance of SHA-256, the security of ML-KEM and the **authenticity** of the channel that carries the invitation. It is an argument, not a proof: the composition of invitation, reply card, handshake and safety code is ours and requires an external cryptographic review before any real use.

PQ alternatives to the tokens exist only as research. MOLE, for example, estimates 4.3–12 KB per presentation and the authors state that some proofs are missing [MOLE]. Besides not being mature, they do not fit in the 120 free bytes of the cell: adopting them means a new frame and therefore a version 2.

## 13. Mature libraries and our own parts

Versions read on 2026-12-29. "Audit" means a public independent verification of which I found a trace.

| Function | Library | Status |
|---|---|---|
| Header encryption | `chacha20`, `hmac`, `sha2` (RustCrypto) | Classic *encrypt-then-MAC* composition, to be written only once in `sigylowire-crypto` |
| E2E: X25519 | `x25519-dalek` 3.0.0 | Used by `x-wing` too. The handshake and the ratchet are ours (RFC 0003) |
| E2E: ML-KEM-1024 | `ml-kem` 0.3.7 (RustCrypto) | Never audited. See the row on ML-KEM-768 |
| ML-KEM-768 | `libcrux-ml-kem` 0.0.13 | Formally verified **in part**: in the status table of its authors some modules are not proved correct, such as `ind_cpa`, sampling and most of the generic serialisation, nor is most of the Neon code. Pre-1.0 |
| ML-KEM-768, alternative | `ml-kem` 0.3.7 (RustCrypto) | Used by `x-wing`. Never audited, as the README states. It is the version chosen with the workspace MSRV 1.88: 0.3.8 requires Rust 1.89 |
| X-Wing | `x-wing` 0.1.1 (RustCrypto) | Passes the vectors of draft 11. Never audited. `libcrux-kem` 0.0.12 declares draft 06: the differences from 11 are editorial and the vectors are the same |
| ML-DSA-65 | `libcrux-ml-dsa` 0.0.13, or aws-lc-rs | Use versions later than the 2026 RustSec advisories |
| AEAD | `chacha20poly1305` 0.11.0 | NCC Group audit, with no significant problems |
| Curves | `curve25519-dalek` ≥ 5.1.0 | Avoid earlier versions: RUSTSEC-2026-0620 |
| TLS | `rustls` ≥ 0.23.46 with aws-lc-rs | Earlier versions: RUSTSEC-2026-0349, reversion to classical key exchange |
| Blind RSA | `blind-rsa-signatures` 0.19.0 | No audit found |
| Proof of work | `equix` 0.8.2 | From the Tor project, LGPL-3.0 licence |
| LIONESS | `lioness-rs` 0.2.0 | Used by Nym's `sphinx-packet`. No audit found |
| Keyed hash in LIONESS | `blake2` 0.11.0 (RustCrypto) | No audit found |
| HKDF, HMAC, hash | `hkdf` 0.13.0, `hmac` 0.13.0, `sha2` 0.11.3; `sha3` 0.12.0 and `shake` 0.1.0 through `x-wing` and `ml-kem` (RustCrypto) | No known audit |
| Wiping, comparisons | `zeroize` 1.9.2, `subtle` 2.6.1 | Widely used |

None of the libraries for X-Wing, ML-KEM and LIONESS in the table has a known independent audit. The formal verification of `libcrux-ml-kem` is partial, concerns the code of that library and does not replace one.

**We do not write:** KEM, key exchange, signatures, stream ciphers, AEAD, hash, KDF, TLS, blind signatures, LIONESS, random generator.

**We write, and it must be reviewed externally:**

1. the layered codec of §6.2, because no ready-made PQ crate exists: `sphinx-packet` 0.8.1 and `nym-outfox` 4.0.0 use only X25519;
2. the slot derivation of §7.3;
3. the root renewal of §7.4;
4. the traffic scheduling of §10;
5. the E2E handshake and ratchet of [RFC 0003](0003-e2e-session.md), including the way it combines ChaCha20 and HMAC.

**SW-100.** The X-Wing implementation MUST pass the vectors of draft 11. The draft is not an RFC yet: an incompatible change requires a new `suite`.

## 14. Edge cases

| Case | What happens | Rule |
|---|---|---|
| **Replay** in the same epoch | The tag is already present: discard | SW-041 |
| Replay after the end of the epoch | The key no longer exists: discard | SW-022 |
| Replay to another node or with another prefix | The AEAD fails | §6.2 |
| Replay after a restart | Open epochs refused | SW-042 |
| Replay of a DEPOSIT in a new frame | Same blob: OK without effects, also after midnight and in a full mailbox | SW-065 |
| Blob copied to another slot or day | The AEAD fails | §6.6 |
| Late DEPOSIT after deletion | Discarded | §8.3 |
| Client **clock** wrong by more than 120 s | Correction before sending | SW-028 |
| Node clock wrong | It discards valid frames, the losses reveal it. After a jump ahead, correcting it is not enough: the node waits for real time to catch up, or restarts with new keys and waits for an epoch document to publish them | SW-020, SW-022, SW-042, SW-085, L15 |
| Sending across the epoch or midnight | Covered by the windows | SW-021, SW-023 |
| Midnight between encryption and sending | The slot remains that of the day on which it was encrypted | SW-023 |
| Deposit without an OK from either mailbox 12 hours after the end of `D` | The content is encrypted again as a new message, with the same `msg_id`, in a slot of the current day, up to day `L + 15`: the recipient removes the duplicate. The old envelope is not put in a new slot, except in the cases of SW-119 | SW-077, SW-119 |
| Message with an OK but without confirmation | Encrypted and sent again once, from day `L + 12` | SW-077, SW-119 |
| Missing **fragment** | Wait, then abandonment 15 days after the last one received. The sender sends the message again | SW-073, SW-077 |
| Fragments out of order or duplicated | Index and `msg_id` order them | §9.3 |
| Inconsistent length or number of fragments | Message discarded | SW-073 |
| Gap in the slot sequence | Forward reads get past it up to 3 positions. The sender does not go more than 3 beyond the first slot for which no mailbox has answered OK. A hole that remains is passed by the closing reads, from 01:00 of `slot_day + 2`, unless it is one of four in a row (L14) | SW-083, SW-089 |
| **Partition:** one mailbox unreachable | The other replica is enough. The repeats of ACK_DELETE towards it take at most 1/20 of the read instants | SW-051, SW-088 |
| Partition: divided authorities | Without 4 signatures there is no new document. After about 3 hours the network stops | SW-024, SW-027 |
| Partition: isolated or dishonest gateway | Old or different document: discovered by signatures, chain and EPOCH_SYNC | SW-063 |
| Mailbox that denies an existing blob | The other replica. If both lie, the sender receives no confirmation and sends the message again from day `L + 12` | SW-051, SW-077 |
| Lost response | DEPOSIT, ACK_DELETE and EPOCH_SYNC are repeated later, with a new frame and SURB. An ordinary FETCH is not: the rotation comes back to that counter. A closing FETCH is never repeated: the one to the other replica leaves in any case | SW-088, SW-033, SW-083, SW-089 |
| Deposit refused | It is not repeated in that mailbox. The other replica is enough; if both are refused, new slot as for a deposit without an OK | SW-088 |
| Late response, after the retry | It is accepted: both SURBs are pending | SW-038, SW-088 |
| SURB of another epoch, or with a first hop that is not an L1 mix | Nothing executed, no response | SW-047 |
| **Outage** that loses the responses for days | Nothing is counted against a mailbox. The closing reads go on: after about two days, the days closed meanwhile are finished unread, and their messages come with the copy of SW-077 (L14) | SW-077, SW-089 |
| Closing FETCH whose gateway is unreachable, that is without a TLS connection | Not sent, then or later: it counts as sent and lost. With both unreachable the client is offline and the closing reads wait | SW-013, SW-089 |
| Connection to the gateway closed before the response | The response is discarded, then as a lost response | SW-015, SW-088 |
| Response that does not open, or malformed, REFUSED with `op` zero included | Keys deleted, then as a lost response | SW-038, SW-037 |
| Crash between encryption and sending | Blob and ratchet are already saved together | SW-052 |
| Reply to an invitation, deposit not confirmed by the end of the expiry day | Same slot until the end of the day after (SW-023), no new slot. The replier keeps the session, because the inviter may have accepted, and shows a contact that never answered | SW-132 |
| Response to the deposit of the reply lost, or crash after sending it | Same blob in the same slot, after the wait of SW-088 | SW-145, SW-088 |
| Deposit of the reply refused | Same reply with the next `n`, then the next day, through the expiry day. Then nothing more is deposited, and the contact is shown as never answered | SW-132, SW-145 |
| Reply deposited in both replicas, inviter away until its blob has expired | Same reply again on day `slot_day + 14`, if not after the expiry day | SW-145 |
| Contact that never answered | Pending: closed under SW-144. Confirmed: it stays until its user closes it | SW-132, SW-144 |
| Reply deposited before the inviter has scanned the card | It waits in the slot, unread, and is deposited again before its blob expires. The inviter reads it after the scan | SW-141, SW-145 |
| Reply card never scanned | No reply is accepted and the invitation expires. The replier sees a contact that never answered | SW-141 |
| Two different cards for the same invitation | Invitation cancelled, start again. After a crash too: the first card is saved before the scan is reported | SW-141 |
| Slot of the block occupied by whoever has `inv`, or mailbox full | New deposit the next day. Warning after two consecutive days with both replicas refused | SW-131 |
| Replier restarted before the handshake | Same card, same keys | SW-140 |
| Only one side has confirmed the comparison | Its mail is processed but held, without confirmation of receipt, at the other, which cannot write yet | SW-143 |
| Comparison never made | Each side closes the contact at the end of day `expiry day + 15` | SW-144 |
| Invitation opened after someone else used it | Used marker, which three lost FETCHes per replica may hide. On the day of acceptance the block may still be there: the reply gives the inviter a notice | SW-146, SW-147 |
| Restore from backup | New sessions, each with a new invitation. Open invitations cancelled, pending contacts closed | SW-075, SW-135 |
| Contact closed, or invitation accepted or cancelled, with an ACK_DELETE scheduled or a DEPOSIT without a response | They are still completed, without the deleted keys. No new slot is written in the definitive flows of the closed contact, or with the block. Closing leaves the invitation flows as before (SW-145, SW-147) | SW-061, SW-088 |
| Client offline for more than 14 days | The oldest blobs have expired. The whole copy of SW-077, if there is one, can be read at least until the start of day `L + 27`; later the sender only sees the missing confirmation | SW-023, SW-077 |
| RESEED with lost confirmation | The recipient reads both variants | §7.4 |

## 15. Requirements and tests

Every test is written **before** the code it verifies. Deterministic vectors use an injected clock and random generator.

| Test | Requirements |
|---|---|
| Alice and Bruno derive the same roots with different reading days, and also when whoever has `inv` redeposits the reply on another day; Alice reads what Bruno wrote on the days in between; earlier roots, `base` and `flow_seed` deleted; fixed vectors for `inv`, `conf`, `ra`, `flow_seed`, expiry day, in both modes | SW-137 |
| Lengths 0, 1, 16383, 16385 and maximum: discard, no proportional allocation | SW-030 |
| Every bit of bytes 0–7 of a MIX frame flipped, one at a time: discard | SW-030, SW-031 |
| Every `kind` on every link: only those in the table accepted | SW-030 |
| Altered `dest`: discard before decapsulation, counting the calls to the KEM | SW-032 |
| Epoch at the boundaries: `start−901`, `start−900`, `end+899`, `end+900`. Clock set back while the node runs: the window stays where it was | SW-020 |
| For every second of two epochs: round trip of 1200 s, with client and node each offset by ±120 s in every combination, always accepted | SW-021 |
| Key and replay set disappear together | SW-022 |
| Clock 5 hours ahead, then corrected: frames of the skipped epochs refused, also after a restart; frames of an epoch after them, with its key, accepted (declared limit) | SW-020, SW-022, L15 |
| Key of `E+1` installed on a running node: a frame of `E+1` opens, the replay of a frame of `E` is still refused. Key of a closed epoch, or second key for the same epoch: refused | SW-022, SW-042 |
| Return after 14 days: at most 14 daily documents plus the current one | SW-025 |
| Document with 3 signatures, with a missing PQ signature, with an earlier epoch: refused | SW-024, SW-025 |
| X-Wing vectors of draft 11 | SW-100 |
| Bit-flip in `ct`, encrypted routing and tag: AEAD error, state unchanged | SW-034, SW-040 |
| Bit-flip in the header filler: the frame passes, the outgoing filler is different | SW-035 |
| Bit-flip in the payload of a request at the first hop: the last one discards and does not obtain the slot | SW-036 |
| Two sends of the same blob: no 16-byte block in common beyond the prefix | SW-033 |
| Known `op`, reserved fields or unused part of the body other than zero: REFUSED | SW-037 |
| `every_malformed_request_gets_the_same_refusal`: every unknown `op`, and every single bit of bytes 1–3 set: no command to execute, and always the same response: first byte `0x80`, status REFUSED, all the rest zero | SW-037 |
| `malformed_request_is_refused_with_op_zero`: six of those cases, with the real cryptography and the whole way back: the same refusal reaches the client, which obtains no response from it and deletes the keys. It does not show that the client counts a lost response (SW-085): that test belongs to the client slice | SW-037, SW-038 |
| REFUSED with `op` zero, for every command: counted as lost, never as a REFUSED. DEPOSIT of the reply or of the block: same blob in the same slot after 40 to 120 minutes, no next `n`, no contribution to the warning of SW-131 | SW-037, SW-088, SW-131, SW-145 |
| SURB: round trip, even if the responder is already in the next epoch; second use discarded, by the client and in the responder's interface; one bit altered in the payload of the response: the gateway delivers, the client discards and deletes the keys | SW-038, §6.3, §6.5 |
| Vector of a SURB and its response from an independent implementation: routing, keys, payload at every hop, DELIVER and opening equal | §6.5 |
| Response at the last second of the window behind 199 queued frames: it opens. Keys absent 10,800 s after the end of the window | SW-038, SW-081 |
| DELIVER with another `epoch`, or with bytes 24–39 other than zero: same result at the client. PAD and DIR with `epoch` other than zero: accepted | §6.1, §6.5 |
| Client and gateway derive the same `session_id`; two connections have different ones; a response for a closed or unknown session reaches nobody | SW-015 |
| SURB with the epoch before or after that of the request, or with an L2 mix, an edge or an unknown node as first hop: command not executed, no frame sent | SW-047 |
| 10,000 responses: wait never above 120 s, consistent mean, same distribution for every command, outcome and load | SW-048 |
| `mailbox_hold_linking_top1_below_bound_at_50_clients` (simulation): with 0.15 requests per second at the mailbox, whoever sees the links of the edge picks the right response less often than a bound fixed before the run; the first simulation gave about 18% | SW-048, SW-002 |
| Padding: 0, 1, 6101, 6102 bytes; 6103 refused; a non-zero byte in every position refused | SW-039 |
| The same frame from N threads: a single `Fresh` | SW-041 |
| Full set: known tag always `Replay`, new tag `Full` | SW-041 |
| Restart without state: replay refused | SW-042 |
| Frame accepted 5 s after the opening of `E+1`, restart with the clock 20 s behind: the same frame is refused, later too | SW-042 |
| Number of the highest epoch missing: no frame accepted with the old keys. An epoch opens by the clock: nothing is saved until a frame is accepted, then the highest open epoch is, once | SW-042 |
| Every cause of discard produces the same external behaviour | SW-043 |
| Whoever knows only `slot_id` cannot deposit; whoever knows only `WriteCap` cannot delete | §7.3 |
| Fixed vector for `slot_id`. DEPOSIT and ACK_DELETE with the right capability and another `slot_day`: the slot of the true day does not change | SW-054 |
| Replicas of the same message: different `slot_id`, key and nonce | SW-051 |
| Simulated crash between every pair of steps of sending: no different blob in the same slot | SW-052 |
| FETCH after ACK_DELETE: OK until midnight, then MISS. Another blob deposited in the slot: REFUSED until midnight | SW-062 |
| ACK_DELETE on a slot never written: OK, memory unchanged | §8.3 |
| Trace of the client with 0 and with 1000 messages queued: same distributions of instants and sizes | SW-080, SW-081, SW-087 |
| Simulation of 30 days with DIR frames: bounded downstream queue, no response lost to a full queue | SW-081, SW-087 |
| For a single slot, the mailbox sees the same distribution of requests and outcomes in real and dummy flows. The differences over the whole history are limit L3, to be measured in the simulator | SW-082, SW-083 |
| Same DEPOSIT repeated with the same token: OK, a single blob and a single spent token. The same when the repeat arrives after the end of the day after `slot_day`, when the mailbox is full and when the slot is deleted. Another blob on the occupied slot: REFUSED in every case. Free slot after its last day, or in a full mailbox: REFUSED, nothing written | SW-065 |
| Invitation of 74 bytes; fixed vector for `auth_hash`; every single bit of version, flags, expiry day, `ra` and block flipped, one at a time, with the checksum recomputed where needed: no session, no field of the block used | SW-050, SW-130 |
| `ra ‖ block` one byte shorter, one byte longer and empty: no session | SW-130 |
| Block of one invitation, with its own `ra` or with that of the other, deposited in the flow of another invitation: refused | SW-130, SW-131 |
| Same `ra ‖ block` deposited on every day through expiry, and in no new slot after a valid reply or a cancellation; a refused reply does not stop it. Deposit sent before the acceptance or the cancellation, response lost: still repeated, also on the next day, same slot and same bytes, with `inv` and the private keys already deleted. Identical message bytes, one `n` per day in two replicas, different blobs. Two invitations: no key and no `ra` in common | SW-131, SW-088 |
| Replier at the boundaries of `D0` and of the end of the expiry day, inviter at those of the end of the day after, each clock at ±120 s: outside `D0` … expiry day, both included, the replier does not start; a reply started inside and read by the inviter before deletion opens, later it is lost. Invitation issued around midnight with expiry at + 29, clocks at ±120 s in every combination: accepted at once. Expiry at + 30: not issued. Expiry day 0 and 29: invalid without underflow; 30: `D0` = 0. Reply in a slot after the expiry day: refused | SW-130, SW-132 |
| After a valid reply, and at the end of the day after expiry without replies: private keys of the block, `inv` and `conf` absent from memory, store and backup, a second reply refused. After a reply refused by the handshake: keys still present | SW-050, SW-132, SW-138, SW-142 |
| Reply deposited again in the same slot: same blob; in the slot of another day: new blob, same handshake message. Second handshake for the same invitation, after a restart or after closing the contact too: refused locally, up to the end of the expiry day by what the replier keeps, then by SW-130. At the end of the day after, `pinv`, the expiry day and the bytes of the reply are absent from memory and store; `inv` is already absent after the handshake | SW-132, SW-144 |
| Reply deposited on the expiry day, both responses lost, reply accepted by the inviter, replier back two days later: session kept, contact shown as never answered, then the first message of the inviter opens and the notice goes. No OK ever received: the same. Remote contact still pending: closed at the end of day `expiry day + 15`. Confirmed contact: still open one year later, closed only by its user, with a simulated crash at every step | SW-132, SW-144 |
| Simulated crash between every pair of steps of accepting a reply: one session or none, never two; nothing sent before the save | SW-138 |
| Handshake vectors. Changing only the X25519 secret, only the ML-KEM one or only `oob_secret` changes the session keys, `flow_seed` and the key of the first message; two handshakes on the same block have different `EK_B` and `ct_0` | SW-136 |
| Honest run: same safety code on both sides; fixed vectors from `transcript_hash` to the 60 digits, with a group that starts with zero | SW-133 |
| Replier replaced by someone who reuses the same identity key, private part included: the inviter's code differs from that of the real replier. Same result when only `EK_B`, `ct_0` or `auth_hash` changes | SW-133 |
| Remote contact: pending on both sides until each user confirms; the confirmation of one does not change the other; a new remote session with the same contact is pending again. In person: confirmed from the start, code offered | SW-134, SW-143 |
| All 256 values of the flags with a recomputed checksum: only `0x00` and `0x01` accepted, for the others no FETCH and no card. Mode flipped on an existing invitation: `auth_hash` does not match, no session. In-person invitation or card from a file, link or text: refused | SW-139 |
| Card of 69 bytes, with a fixed vector; every bit flipped, one byte more or less, card of another invitation: refused, the invitation stays. Same card scanned twice: no effect. A valid but different one, in both orders: before acceptance the invitation is cancelled, keys deleted, no reply accepted, marker from the next day; after acceptance, only the request to compare the safety code. Simulated crash between every pair of steps of the scan: no scan reported and no FETCH on `inv/B` before the save; after a reported scan, a restart and a different card, the invitation is cancelled; a reported cancellation is still there after a restart | SW-140, SW-141 |
| Crash and restart at every point between scan and handshake, and repeated scan: same card, same `IK_B` and `EK_B` in the reply. Card scanned by the inviter after the replier's handshake: the reply is accepted | SW-140, SW-142 |
| In person, reply already in the slot and card not scanned: no FETCH on `inv/B`, no ACK_DELETE; after the scan the reply is accepted | SW-141 |
| In person, adversary with only `inv` and all the X25519 private keys: refused, invitation not consumed, the real reply then accepted. Adversary with both codes and other keys: refused. Adversary with both codes and the private keys of `IK_B`, `EK_B`: accepted, with a different safety code (declared limit) | SW-133, SW-141 |
| Replier after the handshake: `oob_secret` and the private halves of `IK_B` and `EK_B` absent from memory and store, `conf` present until the first valid message from the inviter. At the end of the day after the expiry day none of them remains, on either side; never in a backup | SW-142 |
| Negative compilation: a pending contact has no operation for writing. Remote handshake: the first message is filler. A pending contact emits only types 2, 3 and 4 and confirms no mail. Mail received on day 1 is neither shown nor announced, and is delivered once after a confirmation on day 20, after a restart too | SW-143 |
| Same incoming messages for a pending contact and for a confirmed one: same distributions of instants and sizes, same deletions seen by the mailbox | SW-061, SW-080, SW-143 |
| Different codes, and pending at the end of day `expiry day + 15`, one second before and after: session, roots, held content and queue, except the requests that SW-088 keeps, deleted together, with a simulated crash at every step; no new message to the other side, activity on the invitation flows unchanged. A confirmed contact is not closed | SW-144 |
| Deposit of the reply with response lost or crash after sending: same blob, same slot, after the wait of SW-088. REFUSED in one or both replicas, for every cause except a malformed request (SW-037): same reply at `n` 1, 2, 3, then the next day, never after the expiry day. REFUSED on the day after the expiry day: no new slot. No response at all until the slot closes, and return after several days: `n = 0` of the current day. OK from both replicas: no deposit on `slot_day + 13`, same reply again on `slot_day + 14`, or on the first later day online, and never after the expiry day; same deposits with the contact answered, closed or neither. No FETCH and no ACK_DELETE from the replier on `inv/B` | SW-145 |
| Accepted reply found again in the other replica, at another `n`, on another day and after a restart: no notice, nor for a blob that does not open. A different message, before or after acceptance: notice, with the private keys already deleted, and the contact stays. Days read: only those that can be written, each once more after it closes. Reply on day D, inviter back at D+3: found and accepted. A message that does not complete the handshake in one replica of a slot: the reply is still accepted, from the other replica or from the slot that follows the REFUSED. Expiry at + 29, reply on the first day, inviter back after 16 days: accepted | SW-145, SW-146, SW-148 |
| Deposit in `inv/A` refused: new deposit the next day, invitation still valid. Warning only with both replicas refused on two consecutive days, not with one replica or on alternate days | SW-131 |
| Used marker: 24 bytes, blob of the usual size, from the day after acceptance through the expiry day, never in a slot that held the block. Marker with one bit changed, one byte more or less: refused, no notice. `ra` that starts with the bytes of the marker: read as a block | SW-147 |
| Block on the previous day and marker on the current one: the marker is found first, even when the first FETCH of the current day is lost: no read of the previous day before each replica of the current one has given a response or three lost FETCHes. One replica always lost and the other MISS: the earlier day is read after the third lost FETCH, not before. One replica lost and the other with the marker: the marker is found. Forged marker and forged reply: notice, no contact confirmed or closed, no invitation consumed, a valid block still starts the handshake | SW-147, SW-148 |
| Restore from backup, with and without a later RESEED: the contact reopens only with a new invitation, with a different code, pending if the invitation is remote. After acceptance the other side makes no read of the old flows and accepts nothing from the old session. No content type carries a block. Restore with an open invitation, issued or scanned, and with a pending contact: the first is cancelled without notices, the second closed, held content included | SW-135 |
| Token reused on another slot, for another day, for another mailbox or with an unpublished key: REFUSED | SW-090 |
| Session without the ML-KEM key of the inviter: refused. Ratchet step without its PQ part: refused | SW-050, SW-070 |
| Every encrypted message, the first and those of every step: 5840 bytes. One byte more or less: local error, nothing sent | SW-071 |
| Position 2000 in a step, or `pn` 2001: refused without derivations. Expiry of the skipped keys: tests of SW-127 | SW-074 |
| Message with an OK and no confirmation: no copy before day `L + 12`, one from then, none after `L + 15`, and the user is told. 64 fragments over two days, recipient reading them as they come: no copy. Fragment without an OK: new slot at 12:00 of the next day, that fragment only. Recipient away 14 days, 32 new slots a day and as many copies due: at least 16 slots a day for new mail; a copy of 64 fragments alone fits in four days. First copy opened on day `L`, last one just before it expires, 30 days later: delivered once, after a restart too. Incomplete message whose copy arrives 15 days after its first fragment: completed. Copy of a message still held: dropped, delivered once after the comparison. Every copy: a new envelope, never the old one. Step full: no copy encrypted. Last envelope deposited again after day `L + 15`: refused by a session that already has it, no confirmation | SW-073, SW-077, SW-119 |
| Reply accepted, in person and remote, inviter with nothing to write, simulated crash at every step: one message of type `3` confirms the first message, and the contact stops being shown as never answered. Response or blob lost: sent again under SW-077. The replier confirms it once, and no further message follows. Same instants and sizes as without it | SW-078 |
| Reassembly with hostile counts and lengths: no allocation beyond the limit | SW-073 |
| Header MAC altered, truncated or computed with another key: discard before decrypting | SW-034 |
| Mark in every byte of the filler: absent from the output of the honest node, for j = 1, 2, 3 | SW-035 |
| `delay_ms` 600,000 accepted, 600,001 discarded | SW-044 |
| Authentic header with invalid routing (`cmd` unknown or of another position, every reserved byte other than zero, delay other than zero at the edge, `NodeId` other than zero in the delivery to the mailbox): discard, replay set unchanged | SW-045 |
| `ct` with a low-order X25519 key and header built on the resulting secret: discard, state unchanged | SW-046 |
| Published LIONESS vector and vector of a whole frame from an independent implementation: keys, routing and payload equal at every hop | §6.2, §6.3 |
| Empty FETCH, then DEPOSIT: no ACK_DELETE, the blob remains | SW-061 |
| Duplicate refused by the session: same ACK_DELETE, with the same distribution of delays, as an accepted message, after a restart too. Local save that fails: no ACK_DELETE, and the message is accepted at the next read | SW-061, SW-124 |
| `ack_delete_timing_is_independent_of_a_drop_window`: 10,000 ACK_DELETE, delay between 1 and 24 hours, independent between the replicas and of the losses around the read | SW-061 |
| `a_withheld_replica_does_not_date_the_ack_delete`: blob opened on `slot_day`, on the day after and later: no ACK_DELETE before 01:00 of `slot_day + 2` on the client's clock. One replica deposited, the other withheld and deposited at any later hour, clocks at ±120 s: the ACK_DELETE never reaches a mailbox that still accepts that DEPOSIT | SW-061 |
| 10,000 random routes on a small network: no operator repeated among the mixes, choice of the mixes independent of the gateways, no mailbox reached from the gateway of the same operator, no return to a gateway other than that of entry | SW-010, SW-011, SW-013 |
| 10,000 SURBs, for every command: the operators of the gateway, of the mailbox and of the forward route appear as first hop with the expected frequency, and the delays of the two routes are independent | SW-014 |
| TLS server offering only X25519, or certificate different from the fingerprint: connection refused | SW-012 |
| DEPOSIT for the next day 241 s before midnight: refused; 240 s before: accepted. Client and mailbox each offset by ±120 s in every combination: a DEPOSIT for the client's current day is accepted when it is sent. `slot_day` two days ago: refused on a free slot. Expiry at `slot_day + 15` | SW-023, SW-053 |
| Mailbox set changed in the middle of the day: placements unchanged | SW-026 |
| No valid document: no sending. Mismatching hash from a mailbox: sending continues. Two documents with 4 valid signatures for the same epoch: no sending | SW-027, SW-063 |
| Clock shifted by 121 s: correction before the first send, no time in the messages | SW-028 |
| The type of the FETCH request contains a single slot | SW-060 |
| Document with `total` 257, inconsistent or duplicated parts: discarded with bounded memory | SW-064 |
| Messages of the same class: same number of frames | SW-072 |
| Backup: no session state inside. Restore: the previous sessions no longer encrypt nor decrypt | SW-075 |
| Check with a test allocator: no key in freed blocks | SW-076 |
| Copy of session state and flow roots, then RESEED sent in a step that has not recovered: the copy derives the new root. Sent in the first recovered step: it does not. The other side never writes: no RESEED heals | §7.4, §9.4 |
| 64 fragments queued for one contact: 32 slots the first day, 32 the second, and the simulated recipient collects them all | SW-086 |
| 100,000 routes drawn: sum of the three delays never above 540 s, consistent mean | SW-084 |
| Responses blocked at 50%: warning within 100 minutes, that is one hour of requests plus the 40 minutes of the last, sending rate unchanged. Loss or delay on one gateway or on one mailbox only: the warning names it. The same for 48 hours: gateways unchanged | SW-085, SW-011 |
| `a_gateway_dropping_replies_after_a_fetch_raises_the_alarm_within_an_hour`: one gateway discards all the responses of a connection for 9 minutes, only once: burst warning within an hour, sending rate and gateways unchanged | SW-085, L11 |
| Simulation of a mailbox and a gateway that discard or hold the replies of one slot: published number of rounds and of full slots to identify the reader, and of the rounds that raise the warning | SW-002, SW-085, L11 |
| `refetch_after_lost_reply_reveals_drop_window` (simulation): after a lost OK the client reads the same slot again and the mailbox sees it; after a lost MISS its reads have the same distribution as without the loss, except on `inv/A` and in the last read of a day of `inv/B`, where the same slot is read again (L11). After a closing FETCH, neither a lost MISS nor a lost OK causes another read of that replica. Published: bits learned per full slot, by fraction of connections hit | SW-002, SW-083, SW-089, SW-146, SW-147, L11 |
| `passive_mailbox_gateway_correlation_rank_on_empty_slot` (simulation): no frame discarded or held, every mix honest. Published: rank of the reader of an empty slot among 500 connections after one day and after two, with the closing read too (SW-089), from the way in, the way back and both, by number of linked reads | SW-002, L12 |
| `r12_epoch_marks_responses_near_the_switch` (simulation): client clocks exact, spread over ±120 s, and all 120 s slow. Published, for a mix of layer 1, 2 and 3: fraction of all its frames, and of the responses alone, that `epoch` and arrival time classify with certainty; advantage (§3.1) of the best guess on the others, for both epochs, by time from the switch; frames of the old epoch left in an honest mix, by time from the switch | SW-002, SW-021, L13 |
| `r13_held_request_near_the_switch` (simulation): one request of `E` held, at the entry of layer 3 and at the gateway, until just before its mailbox stops accepting it, today and with the cutoff of Q9 (f), clocks exact and spread over ±120 s. Published: other frames of `E` that leave that mailbox with its response, and how often a layer 1 mix pairs the two | SW-002, L13 |
| `gateway_held_request_marked_at_colluding_mailbox` (simulation): the gateway holds the requests of one connection past `S + 60`, with 50, 500 and 5000 clients, clocks exact, spread over ±120 s and all 120 s slow. Published: how often they are the only requests of `E` that reach a colluding mailbox after that instant, and how often the latency threshold raises the warning | SW-002, SW-085, L13 |
| Lost response to a DEPOSIT, ACK_DELETE or EPOCH_SYNC: retry between 40 and 120 minutes, at a scheduled instant, new frame and SURB, same blob; a late first response is still accepted. Lost FETCH: same instants and same order of flows as after a MISS. REFUSED and OK for the same command and slot, in both orders: the result is OK. REFUSED alone: no repeat, with the contact open or closed. Slot already opened, then a late MISS, a late OK and the blob of the other replica: nothing changes, no other ACK_DELETE | SW-088 |
| ACK_DELETE scheduled and DEPOSIT sent without a response, then contact closed, old flows abandoned, invitation accepted or cancelled, with a simulated crash at every step: same requests, same bodies and same distribution of instants as without the closure, whatever the user content. Meanwhile nothing that the closure deletes, session keys, roots and `inv` included, stays in memory or store. Wiped at the first OK or REFUSED, or at the limit of SW-088. Restore from backup: only the requests in the backup are completed | SW-061, SW-088, SW-135, SW-138, SW-144 |
| `repeats_never_starve_the_reads`: one mailbox silent for good, out of 4 and out of 10, and all responses lost for 5 days. The draw has the same results with nothing due and with 5000 repeats due; no repeat of an ACK_DELETE leaves at an instant it did not mark, or while a first send is due; no EPOCH_SYNC is repeated after the next one has left; every day is finished. First sends leave at the same instants as without repeats of ACK_DELETE. An EPOCH_SYNC and three first sends due together leave at four instants in a row, the EPOCH_SYNC first. An ACK_DELETE whose blob has expired never leaves, on every flow, with the contact open or closed | SW-061, SW-063, SW-088 |
| One OK out of two: the sender goes on; none: it stops 3 positions beyond. Every pattern of holes over the 32 counters, with 0 to 32 already opened: closing reads every blob that a mailbox holds, except behind four counters in a row without a blob; an opened counter among them starts the count again; no ACK_DELETE for a hole. Empty day: finished after 8 closing FETCHes, not after one MISS | SW-089 |
| For every combination of responses to the closing FETCHes (OK, MISS, a blob that does not open, REFUSED, malformed, lost), and with a crash at every step: at most one for each replica. With each MISS replaced by a lost response: same FETCHes at the same instants. No walk ends, and none goes beyond the fourth counter without a blob, before 40 minutes | SW-089, L11 |
| `closing_reads_with_mailbox_180s_behind`: client 120 s fast, DEPOSIT at the last instant at which that mailbox accepts it: no closing FETCH arrives before it. No closing FETCH one second before 01:00 of `slot_day + 2`, no ordinary one after | SW-023, SW-089 |
| `offline_client_keeps_its_closing_reads`: both gateways unreachable for three days, from every hour of `slot_day` and of the two days after: no closing FETCH leaves and none counts as sent, and the days close after it. Both connected and every response lost: neither counts as unreachable | SW-089 |
| 100,000 ordinary visits, real and dummy flows: current day 3/4 and previous day 1/4 from 01:00; before 01:00, 3/4, 1/8 and 1/8; in each day the next counter 3/4, one of the following three 1/4. Same distribution with every response lost, for the same opened counters | SW-083 |
| `losses_change_no_closing_read`: empty days, no ACK_DELETE or EPOCH_SYNC due, same random draws. One gateway or both discard every response, or one burst an hour, for three days; or one mailbox is silent for good; or one gateway is unreachable for three days. As without the fault: same closing FETCHes, at the same instants, through the same gateways. Those of an unreachable gateway are not sent, then or later. The two FETCHes of a counter use different gateways, each way in half of the cases, unless SW-013 leaves only one way or one gateway | SW-013, SW-085, SW-089, L11 |
| `losses_mark_the_connection_of_a_closing_read` (simulation): 500 connections in 2, 8 and 32 groups, with a colluding mailbox. One gateway, then two, discard the responses of all groups but one, in turn, or close their connections. Published: how often the group guessed from a closing read is right, with the repeats of SW-088 | SW-002, SW-088, SW-089, L11 |
| `closing_reads_fit_the_budget_by_number_of_flows` (simulation): 32, 64, 128 and 256 flows, always online and after 7 and 14 days offline. Published: time to close a day, days that expire before it, blobs left unread, also with all responses lost for 1, 2, 3 and 5 days. Same closing reads on real and dummy flows | SW-082, SW-086, SW-089, L16 |
| Quantity of tokens collected identical with 0 and with 1000 messages | SW-091 |
| Client above the rate: discard without calls to the KEM; full store: the existing blobs remain | SW-092, SW-093, SW-094 |
| 1000 reconnections in a row: no frame beyond the earned credit, the other clients keep their own quota | SW-092 |
| Estimate of 99 online clients: warning visible | SW-001 |
| Simulator report published with parameters and results | SW-002 |
| Fuzzing of frame, cell, document and content: no panic | all |

**How this specification changes.** A change to a number or a rule updates the requirement and its test in the same PR. The adversarial review opens findings with severity, scenario and regression test. A finding is closed with a change, or as a limit declared in §16.

## 16. Accepted limits and open questions

### Limits accepted in v0.1

| | Limit |
|---|---|
| L1 | No numerical guarantee against A7 in the long term, nor with few users |
| L2 | The ISP and the two gateways know that the user uses SigyloWire, from which IP and when they are online |
| L3 | A mailbox can link the repeated reads of the same empty slot, from its day until its only closing read, after 01:00 of `slot_day + 2` (SW-089). If a slot fills up and right afterwards the reading of a new one begins, several colluding mailboxes can hypothesise that they belong to the same flow. Dummy flows too have a history different from real ones, because writer and reader are the same person |
| L4 | A contact can bound the time at which a message was collected, from the midnights at which its two replicas disappear. If it was collected before the start of `slot_day + 2`, they learn only that. If later, a window of about 47 hours when both disappear together, about 23 when on two different days; losses widen it. Many messages collected at the same moment, as after an absence, give many independent delays and narrow it: with 64, to within about an hour *(estimate)*. The confirmations of receipt (§9.3) have no minimum delay: a contact who keeps reading the reverse flow may bound the reading time better than this. Hypothesis, not measured |
| L5 | Colluding first and last nodes can confirm a route by destroying the frame |
| L6 | Three dishonest authorities can split the network; four can replace it |
| L7 | The issuer can refuse tokens, and therefore censor. It cannot identify who uses them |
| L8 | The unforgeability of the tokens is not PQ |
| L9 | Almost 100 MB per day between upstream and downstream, and continuous work: heavy on mobile networks and battery. Whoever is often offline has less protection |
| L10 | A remote invitation does not authenticate the replier: whoever has `inv` can impersonate them. They receive no user content before the safety code is compared, but the client cannot know whether the user really compared it. In person, a quantum adversary who has photographed both codes can impersonate them, and nothing requires the comparison that would reveal it. In both modes whoever has `inv` can also block the contact, forge or suppress the notices of use (SW-148), and see the days on which the inviter deposits and the reply appears, that the block and the reply were collected, and that the invitation was used. The replier cannot tell an inviter who never accepted from one whose first confirmation was lost (SW-078): a confirmed contact that never answered stays open, with a flow and mail that may be for nobody, until its user closes it (SW-132). Whoever can replace the invitation defeats the authentication of the inviter too. The composition has not been reviewed externally (§7.2, §12). After a restore from backup, every contact needs a new out-of-band invitation (SW-135) |
| L11 | L5 applied to replies: a mailbox and a gateway of the client that collude can mark the replies of one slot, by discarding or holding them, and find the connection that reads it. **The gateway discards** the replies to a part of the connections after each FETCH. With one exception, it works only on slots that hold a blob: after a lost OK the client reads the same slot again, while a lost MISS blends in with the normal repeated reads. The exception is on `inv/A` (SW-147) and in the last read of a day of `inv/B` (SW-146), reads that a MISS would end: a lost MISS too is followed by a new read of the same slot, so whoever also has `inv` can use the empty slots. It is not measured. The closing reads of SW-089 are not an exception: each replica receives one, whatever the response. On a slot that holds a blob the loss of both still shows, because no ACK_DELETE follows. A lost response to an ACK_DELETE or an EPOCH_SYNC has it sent again in the place of a read, but within the limits of SW-088. If one gateway, or two that collude, discard all the responses of 7 groups of connections out of 8, in turn, the instant of a closing FETCH gives a colluding mailbox the right group as often as without the attack, about 13% *(simulation)*. What remains is that losses take from the FETCHes 2–4% of the read instants, 5% at most, for as long as repeats are due, even days after the attack. A repeat that arrives late also hints at how many the reader has waiting: after an outage or with a silent mailbox the median wait is 2 to 5 days. **One gateway that closes a connection**, or discards its requests, stops all the reads through it. A colluding mailbox that never receives a closing FETCH then suspects the connections hit, on empty slots too. If the gateway leaves one group out of 8 connected at a time, a closing FETCH that arrives gives the right group in 21% of the cases, where chance gives 12.5%; if it waited for the connection, in 56% *(simulation)*. Two colluding gateways that cut together, or one that cuts while the other is unreachable, put the client offline: every request that arrives, closing or not, then comes from the connections left up. The attack on a slot ends with the first OK that arrives, so cutting off half of the connections each time gives about 2 bits per slot: identifying one connection among 500 takes about 4–5 full slots that the mailbox can link to each other. Harder discards need fewer: about 4.7 bits per slot by cutting off 90% *(estimates)*. The delay of ACK_DELETE (SW-061) does not close this variant, because the repeated FETCH is enough. A connection hit once in an hour loses about 8 replies in about 9 minutes, that is about 15% of the replies of that gateway and 7.5% of the total: below the hourly threshold of SW-085, which is why there is one for bursts. **The mailbox discards**, and the gateway only counts requests against replies: with 1% natural loss, a connection lacks 13 ± 3.6 replies out of 1320 per day. 45 marked replies in a day stand out by about 12 standard deviations; the 10 or so that a single slot gives per gateway, by about 3 *(estimate)*. **The mailbox holds**, and nothing is lost: in simulation with 500 connections and routes of up to 600 s, the reader is first among the candidates after one day with holds of 1200 s, both with 45 and with 9 reads per day through that gateway; with 600 s, fourth and 72nd, and improving over the days. SW-085 makes these attacks sometimes visible, it does not stop them |
| L12 | A mailbox and a gateway of the client that collude can correlate times **passively**, in both directions, with every mix honest and without discarding or holding anything: the client has nothing to notice. The mailbox records when it receives and answers each FETCH of a slot; the gateway counts, for each connection, the frames that entered shortly before and the replies that arrived shortly after (about 92% arrive 60–400 s after the FETCH). In simulation, with 500 connections always online and 8–10 linked reads of an empty slot in a day through one gateway, the median rank of the reader among the candidates is about 70–230, where chance gives 250. The spread is wide: in single runs the reader is sometimes among the first 10. With 19 reads the median rank is about 6–16. An empty slot can be linked only until its day is closed (L3), so over about two days and one later read, while the figures above are for one day; whoever could link more slots to the same reader would add up the evidence. The return route did not create this limit, which already exists on the way in. No countermeasure in v0.1 |
| L13 | **The epoch marks responses near its switch.** Requests change epoch at `E_send`, while a response keeps the epoch of its request (SW-021, SW-047), and `epoch` is in clear for every mix. With `S = start(E+1)`, clients send their last requests of `E` at `S − 600`, or at `S − 480` if their clock is 120 s slow; the responses follow for up to 660 s, 540 of route and 120 of wait. The two windows that follow hold if every client respects SW-021 with a clock within the 120 s of SW-028: a request of `E` sent later can fall inside them. **Layer 1:** from `S − 480` to about `S + 180`, every frame of `E` that comes from an edge is a response. **Layers 2 and 3:** the same holds from about `S + 60` to about `S + 720`, because a request too can spend up to 540 s in the earlier mixes. Links and queues can move these limits by some seconds. Each window lasts about 660 s out of 3600, 18% of the time, but holds far fewer frames, because few responses are that late: with exact clocks, about 2.6% of all responses at layer 1, that is 1.3% of its frames, and less than 0.1% at layers 2 and 3. If all clients were 120 s slow, layer 1 would reach 5.7% and 2.8%. **Outside certainty** a mix can still guess. A response is on average 205 s older than its request, so at every layer the frames of `E` soon become mostly responses, and the first ones of `E+1` are mostly requests: with exact clocks, 205 s after `S − 600`, about 96% of the frames of `E` at layer 2 and 85% at layer 3 are responses. The mean advantage over the hour is about 0.06 at each layer *(estimates, by numerical simulation of the delays of SW-084 and SW-048 alone)*. **What the mix learns:** the kind of the frame, request or response. Layers 1 and 3 have an edge next to them, and so also learn whether it acts as mailbox or as gateway for that frame; layer 2 learns only the kind. None of them learns the client, the slot, the command or the outcome. An observer of the links alone does not see the epoch. **What it adds to a coalition:** whoever controls the nodes before and after an honest mix looks for a frame only among those of the same epoch, and at the end of an epoch these run out. In an honest layer 1 mix, compared with the usual, about half are left 2 minutes after `S − 600` and about a sixth after 5 *(estimates, exact clocks)*. The late responses have less company there. How much this helps to find who reads a slot has not been measured. These figures assume that nobody delays requests. **A gateway that holds requests** and a mailbox that colludes with it do not need any mix. The last honest request of `E` reaches its mailbox by `S + 60`. The gateway reads `epoch`, holds the frames of one connection and releases them after `S + 60`: every request of `E` that the mailbox then receives comes from that connection, with its slot and its command. In simulation this holds in every run, with 50, 500 and 5000 clients, clocks exact, spread over ±120 s or all 120 s slow. If it releases them soon after, the responses are back within the 40 minutes of SW-085 and no loss is counted: only the latency threshold can notice. **Whoever holds a request without the mailbox** may make its response the only frame of the old epoch that leaves that mailbox, and a colluding layer 1 mix could then pair the two whatever the wait of SW-048. In simulation it always succeeds, for a holder at the entry of layer 3 as for the gateway. A mailbox that refused requests of `E` from `S + 240` on its own clock would refuse no honest one, even with 60 s of links and queues. It would shorten the time in which such a response can leave after every honest one: from 840 to 300 s with exact clocks and instant links, from 780 to 240 s with clients and nodes 120 s slow and 60 s of links and queues. That lowers the success of the gateway to between 69% and 97% *(simulation, 5000 clients all slow and 50 with exact clocks)*, changes nothing for the holder at layer 3, and a colluding mailbox would ignore it. No countermeasure in v0.1 (Q9) |
| L14 | **Slots out of reach.** Until 01:00 of `slot_day + 2` a hole left by a lying mailbox hides the counters more than 3 beyond it. Then the closing reads of SW-089 pass it. Four things stay out of reach: what lies beyond four holes in a row; a blob whose two closing FETCHes are both lost, for example because SW-013 leaves both to a gateway that discards them or is unreachable (with `k` operators that run equal shares of the mailboxes, at most about 2/k² of the slots, 1/k² for one given gateway); a blob with one replica in a silent mailbox, or read through a gateway that discards everything or is unreachable, if the other replica is missing or its only closing FETCH is lost, even if the mailbox or the gateway comes back; and what is not reached before the blobs expire, because of an absence or too many flows (L16). In simulation, with one silent mailbox out of 4 or out of 10 and a client back after 5 days, about 0.3% and 0.1% of the blobs of 14 days held by the other mailboxes stay unread. With one gateway unreachable for three days and every operator running 2 mailboxes, about 1% of the blobs deposited meanwhile with 5 operators, 0.35% with 10. **With both connections up and all responses lost**, the days closed meanwhile are finished unread: with an outage of 1, 2, 3 and 5 days, 0%, 12%, 39% and 64% of the blobs deposited during it, or 0.04%, 2%, 9% and 23% of those of 14 days *(two gateways, 32 flows, 1% of losses, repeats included)*. What had an OK is sent again only from day `L + 12` (SW-077). Two REFUSED for the same counter, for example from two full mailboxes, are final (SW-088): that day the flow writes at most 3 slots beyond it. New mail then waits for the counters of the next day, the refused message for 12:00 of that day |
| L15 | **A clock that jumps ahead.** A node cannot tell it from the passing of time. It closes the epochs it skips and deletes their keys (SW-022), so once corrected it accepts nothing until real time has caught up; a restart does not bring the keys back. A mailbox whose clock jumps by days also deletes blobs before their time (SW-023). Whoever controls the time source of a node can thus stop it, but no replay and no old key comes back |
| L16 | **The reads do not grow with the flows.** Of 2160 reads per day, 480 are ACK_DELETE and 4 EPOCH_SYNC. The other 1676 are FETCHes, about 240 of which open a blob, as many as the slots that a client writes. With 32, 64, 128 and 256 flows, each flow receives 52, 26, 13 and 6.5 FETCHes per day, and 45, 22, 11 and 5.6 without those that open a blob. The 32 slots per day of SW-086 need at least 32: already with 64 flows a contact who writes that much is not read in time. Closing an empty day (SW-089) takes 8, out of half of the visits: 6.5 with 128 flows and 3.3 with 256. In simulation, with those 240 slots spread evenly over the flows and 1% of losses, with 32 and 64 flows all days are closed, in about 10 and 19 hours; with 128 about 70% expire before they are finished and 0.3–0.5% of the blobs unread; with 256, all of them and 2.5%. A client that receives a lot falls behind with 32 flows too: at 600 opened blobs per day 0.3% stay unread, at 800 15%, at 1000 26%, and after 7 days offline at 600 per day 34% of those still held. The practical limit is about 500 per day, while SW-086 lets 32 contacts write 1024. What expires unread arrives with the copy of SW-077, if that is read. SW-089 did not create this limit. The ways out are a higher read rate, fewer flows, or fewer slots per day: a decision still open, with Q3 |
| L20 | The E2E handshake and ratchet are our own composition: no audit, and no published proof covers them. Their own limits are in [RFC 0003, §12](0003-e2e-session.md#12-known-limits) |

### Open questions

| | Question | Current proposal |
|---|---|---|
| Q1 | The codec follows Outfox but is not identical: header brought back to constant size, context in the derivation, *encrypt-then-MAC*. The proof does not carry over by itself | Question for the external cryptographic review, before any real use |
| Q2 | Which ML-KEM parameters the E2E session uses | **Closed.** ML-KEM-1024 of FIPS 203 everywhere, with our own ratchet (§9.1) |
| Q3 | 32 flows and 60 s of delay are reasoned choices, not measured ones | Simulator of SW-002 |
| Q4 | Who runs the 5 authorities and the issuer | Project decision, necessary before a public network |
| Q5 | Binary encoding of the epoch document | Separate RFC |
| Q6 | How to authenticate the inviter against A9, what the safety code must cover and how to reopen a contact after a restore | **Closed.** Commitment to the whole block in the invitation, code over the whole exchange, new invitation after a restore (SW-130 to SW-138). What remains is L10 |
| Q7 | Loops generated by the mixes, which would let a mix detect an n−1 attack against itself | Not in v0.1. They need no new `cmd` and no change of format: a mix of layer `k` can send an EPOCH_SYNC with a SURB that passes through itself. To be designed |
| Q8 | Two attacks on the wait at the mailbox, **not verified**. SW-081 sets no order for the downstream queue: a colluding gateway could move a held reply to the front and hide 100–150 s of the hold from the latency measured by SW-085. An n−1 attack that blocks the other arrivals at a mailbox for 120 s would leave a request alone with its response and cancel the effect of SW-048; it would show only through the losses it causes | Verify both in the simulator, then decide whether SW-081 must fix the order |
| Q9 | How to remove or reduce L13. Taking `epoch` out of the clear part would not be enough: the node learns it from the key that opens the frame. Ways to examine; (a), (b) and (c) would also change SW-021:<br>**(a) Later epoch for the SURB:** the client applies `E_send` to an instant `x` seconds after the send. It reduces the difference without removing it, since the first frames of `E+1` would be responses; SW-047 changes, and beyond `x` = 60 s the margin of §5.1 is used up and the windows must grow.<br>**(b) Requests that keep `E` for a random time after the switch:** they cover part of the late responses, but the last frames of `E` are still responses. The time must be drawn for every frame, with one law for all clients, or it marks the client; beyond 60 s the windows must grow, with keys that live longer and larger replay sets. It is the only one of these ways that gives company, at a colluding mailbox, to requests held by the gateway, and only until the last honest request arrives.<br>**(c) Two SURBs per request, one for each epoch, and the mailbox uses the current one:** only the difference between the clocks remains. It costs 4836 bytes more in every request, so a larger frame, and the mailbox could choose the epoch to mark a response for a colluding gateway (L11).<br>**(d) Longer epochs:** the same number of marked frames at each switch, but fewer switches; keys live longer and replay sets grow.<br>**(e) Keep L13:** no cost, and the leak stays.<br>**(f) Request cutoff:** the mailbox neither executes nor answers a request of `E` from `end(E) + 240` on its own clock. No cost in bytes. It concerns only whoever holds requests for an honest mailbox: it shortens the window of the gateway, does nothing against a holder at the entry of layer 3, and a colluding mailbox ignores it (L13) | Measure L13 in the simulator, then decide |
| Q10 | A DEPOSIT towards a mailbox that never answers is repeated until the limit of SW-088, and its repeats take deposit instants from the other deposits. Those of ACK_DELETE are limited by SW-088. A cap on the repeats would have to be the same for every contact, or it would reveal a closure | Take the number from the simulator, then decide |
| Q20 | Whether the composition of the E2E session holds | Questions for the external cryptographic review, in [RFC 0003, §13](0003-e2e-session.md#13-questions-for-the-external-reviewer), before any real use |

## 17. References

- **[OUTFOX]** Outfox: a Postquantum Packet Format for Layered Mixnets. <https://arxiv.org/abs/2412.19937>
- **[LIONESS]** R. Anderson, E. Biham, Two Practical and Provably Secure Block Ciphers: BEAR and LION, FSE 1996. LIONESS is defined in §6. <https://www.cl.cam.ac.uk/archive/rja14/Papers/bear-lion.pdf>
- **[RFC 8439]** ChaCha20 and Poly1305. <https://www.rfc-editor.org/rfc/rfc8439>
- **[RFC8446]** TLS 1.3; the exporter is in section 7.5. <https://www.rfc-editor.org/rfc/rfc8446>
- **[RFC 7693]** BLAKE2. <https://www.rfc-editor.org/rfc/rfc7693>
- **[EROR]** Tagging attack on the Sphinx payload and alternative format. <https://eprint.iacr.org/2024/020>
- **[LOOPIX]** The Loopix Anonymity System, USENIX Security 2017. <https://arxiv.org/abs/1703.00536>
- **[TRILEMMA]** Anonymity Trilemma: Strong Anonymity, Low Bandwidth Overhead, Low Latency. <https://eprint.iacr.org/2017/954>
- **[MIXMATCH]** MixMatch: Flow Matching for Mixnet Traffic, PoPETs 2024. <https://petsymposium.org/popets/2024/popets-2024-0050.php>
- **[PIGEONHOLE]** Pigeonhole and BACAP, Katzenpost. <https://katzenpost.network/docs/specs/pigeonhole/>
- KEMSphinx, Katzenpost. <https://katzenpost.network/docs/specs/kemsphinx/>
- X-Wing, draft 11, 23 September 2026. <https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/>
- **[RFC10024]** ML-KEM hybrid groups for TLS 1.3. <https://www.rfc-editor.org/rfc/rfc10024>
- **[RFC10049]** Roughtime, experimental. <https://www.rfc-editor.org/rfc/rfc10049.html>
- **[RFC9474]** RSA Blind Signatures. <https://www.rfc-editor.org/rfc/rfc9474.html>
- **[RFC9578]** Privacy Pass Issuance Protocols. <https://www.rfc-editor.org/rfc/rfc9578.html>
- ARC, expired draft. <https://datatracker.ietf.org/doc/draft-ietf-privacypass-arc-crypto/>
- ACT, expired draft. <https://datatracker.ietf.org/doc/draft-schlesinger-privacypass-act/>
- **[MOLE]** The post-quantum future of web privacy, Cloudflare. <https://blog.cloudflare.com/vole-mole/>
- Specifications of Signal and analyses of ratchets: [RFC 0003, §17](0003-e2e-session.md#17-references)
- Verification status of `libcrux-ml-kem`. <https://github.com/cryspen/libcrux/blob/main/libcrux-ml-kem/proofs/verification_status.md>
- vodozemac audit, 2022. <https://matrix.org/blog/2022/05/16/independent-public-audit-of-vodozemac-a-native-rust-reference-implementation-of-matrix-end-to-end-encryption/>
- Equi-X in the Tor specification. <https://spec.torproject.org/hspow-spec/v1-equix.html>
- RustSec advisories. <https://rustsec.org/advisories/>
