# Domain vocabulary

One term, one type, one owner. The code uses the name in the first column, without synonyms. The specification prevails over this page.

If a row names several crates, the first is the owner; the others implement or use the term, as stated.

| Term | Meaning | Invariant | Crate |
|---|---|---|---|
| `Frame` | Transmitted unit: prefix, opaque routing, body | identical size for every command | `sigylowire-core` |
| `Epoch` | Mixnet epoch: validity of the node keys and of the replay tags | the accepted window never moves back | `sigylowire-core` |
| `SlotDay` | Period from which the slots are derived | never interchangeable with `Epoch` | `sigylowire-core` |
| `ReplayTag` | Fingerprint of a frame for a single hop | derived from the hop's secret, never in the frame | `sigylowire-core` |
| `ReplayGuard` | Memory of the accepted tags | check and insertion in a single operation | port in `sigylowire-core`, persistence in `sigylowire-runtime` |
| `FrameOpener` | Port that authenticates and opens a layer | returns nothing if the MAC is wrong | port in `sigylowire-core`, realised by `sigylowire-mix` through the cryptographic ports that `sigylowire-crypto` implements |
| `KeyDerivation` | Port for deriving keys and fingerprints: HKDF and SHA-256 | same inputs, same result; different labels give independent results | port in `sigylowire-core`, implemented by `sigylowire-crypto` |
| `Action` | Outcome of the opening: `Forward`, `Deliver` to the mailbox or `DeliverToClient` | an intermediate node sees neither padding nor command; the gateway of a client passes the payload on unchecked | `sigylowire-core` |
| `SlotId` | Name of a single-use place in a mailbox | not linkable to other slots of the same client | type in `sigylowire-core`, slot lifetime in `sigylowire-mailbox` |
| `SlotChain` | Derivation of the slots from a shared secret | no slot reveals the next one | `sigylomail-client` |
| `Session` | State of the E2E encryption with one contact | a refused message leaves it unchanged; a single owner (SW-121, SW-128) | `sigylomail-client` |
| Step | One sending chain of a session, numbered by a single counter: even for the replier, odd for the inviter | opens only after a message of the step before (SW-114, SW-120) | `sigylomail-client` |
| `Envelope` | Encrypted message of a session, the content of a `Blob` | fixed size; leaves the session only after the save (SW-116, SW-118) | `sigylomail-client` |
| Last envelope | Most recent envelope of the sending step | goes into a new slot, identical, only at the cap or when a reply is due (SW-119) | `sigylomail-client` |
| `SkippedKey` | Message key kept for an envelope not yet arrived | bounded in number and days, deleted when used (SW-126, SW-127) | `sigylomail-client` |
| Closed step | Receiving step already passed, remembered by its digest | an envelope of a step with another digest, or not listed, is `Diverged` (SW-120) | `sigylomail-client` |
| Reply due | The peer is waiting for one of our messages to go on | an ordinary deposit turn, never extra traffic (SW-124) | `sigylomail-client` |
| `Refusal` | Why a session refuses an envelope: `Duplicate` or `Diverged` | never visible on the network (SW-124) | `sigylomail-client` |
| Recovery day | Day on which this device last created KEM material that entered the root | never the day the step was completed (SW-129) | `sigylomail-client` |
| `WriteCap`, `DeleteCap` | Right to deposit, right to delete | distinct types; reading does not require one, FETCH shows only the `SlotId` | `sigylowire-core` |
| `Blob` | Encrypted content of a slot | fixed size, opaque to the mailbox | `sigylowire-core` |
| Cell | Content of the payload, behind the check zeros: a `Request` or a `Response` | one size, fixed offsets | `sigylowire-core` |
| `Surb` (SURB) | Single-use return path, inside a request | never reused: whoever answers consumes it | type and format in `sigylowire-core`, built and used by `sigylowire-mix` |
| `Delivery` | Request handed to the mailbox, still closed | opens only if its SURB has the epoch of the frame (SW-047) | `sigylowire-core` |
| `Response` | Answer to one request, with its `Status` | never confused with a request; same size | `sigylowire-core` |
| `PendingReply`, `PendingReplies` | Keys with which the client opens a response, and the only place that holds them | gone at the first DELIVER with that `SurbId`, even if it does not open, or at expiry (SW-038) | `sigylowire-mix` |
| `SurbId`, `SessionId` | Name of a pending reply; connection between client and gateway | known only to client and gateway, never shown by `Debug` | `sigylowire-core` |
| `Edge` | Node that acts as both gateway and mailbox | a request enters through an operator different from the mailbox's one (SW-013) | `sigylowire-node` |
| Flow | Sequence of slots in a single direction between two contacts | never visible on the network | `sigylomail-client` |
| Dummy flow | Flow that the client writes and reads by itself | to the mailbox it is identical to a real one, deletions included (SW-082) | `sigylomail-client` |
| `Invitation` | What the inviter delivers out of band, as a QR code or a link: mode, expiry day, secret `inv` and `auth_hash` | single-use; the mode never changes (SW-139); whoever has it can reply, so `Debug` never shows it | `sigylomail-client` |
| `SafetyCode` | The 60 digits that two contacts compare | derived from the `transcript_hash`, never from the identity keys alone (SW-133); not a secret | `sigylomail-client` |
| `ReplyCard` | QR code with which the replier answers an in-person invitation: secret `conf` and hash of the replier's keys | one per invitation, never on the network; `conf` never enters a backup (SW-140, SW-142) | `sigylomail-client` |
| `PendingContact` | Contact from a remote invitation, safety code not yet confirmed | has no operation for writing; mail received is held; becomes a `Contact` only through the user's confirmation, or is closed (SW-143, SW-144) | `sigylomail-client` |
| Held content | Mail received by a `PendingContact` | neither shown nor announced nor confirmed to the sender; delivered in the transaction of the confirmation, or deleted unread (SW-143, SW-144) | `sigylomail-client` |
| `Content` | What one envelope carries: kind, `msg_id`, confirmations, data | one encoding, in which every unused byte is zero; anything else is dropped (RFC 0001, §9.3) | `sigylomail-client` |
| `Disposition` | What the store does with a received message: `Deliver`, `Hold`, `Protocol` or `Drop` | decided by the domain, from the content and the status of the contact; the store only leaves out the duplicates (SW-119); the ACK_DELETE does not depend on it (SW-061) | `sigylomail-client` |
| `ContactStore` | Port for one transaction of one contact, its session included | everything is saved, or nothing | port in `sigylomail-client`, over the encrypted store still to be written |
| `Contact` | Person one can write to, with a single E2E session | born only from an in-person invitation or from a confirmed `PendingContact`; a new session never inherits the confirmation (SW-135) | `sigylomail-client` |

## Commands

| Command | Does | Must not reveal |
|---|---|---|
| DEPOSIT | writes a `Blob` to a slot | sender, IP |
| FETCH | reads a single slot per request | whether mail was expected, which slots belong to the same client |
| ACK_DELETE | deletes a slot after its `Blob` has been opened, on real and dummy flows (SW-061); takes effect at midnight UTC (SW-062) | which flows are real, at what time the mail was collected |
| EPOCH_SYNC | aligns the epoch | the client's identity, through an epoch served only to it |

## Boundaries between contexts

- **Transport** (`core`, `mix`) knows no conversations.
- **Mailbox** (`mailbox`) knows slots and blobs, not users.
- **Conversation** (`client`) knows the contacts and never exposes them to the other two.

A type that crosses a boundary carrying knowledge of the other side with it is a design defect, even if it compiles.
