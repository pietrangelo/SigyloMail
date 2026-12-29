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
| `Action` | Outcome of the opening: `Forward` or `Deliver` | an intermediate node sees neither padding nor command | `sigylowire-core` |
| `SlotId` | Name of a single-use place in a mailbox | not linkable to other slots of the same client | type in `sigylowire-core`, slot lifetime in `sigylowire-mailbox` |
| `SlotChain` | Derivation of the slots from a shared secret | no slot reveals the next one | `sigylomail-client` |
| `WriteCap`, `DeleteCap` | Right to deposit, right to delete | distinct types; reading does not require one, FETCH shows only the `SlotId` | `sigylowire-core` |
| `Blob` | Encrypted content of a slot | fixed size, opaque to the mailbox | `sigylowire-core` |
| Cell | Payload of the frame, delivered to the last hop | contains one command at fixed offsets | `sigylowire-core` |
| SURB | Single-use return path | never reused | `sigylowire-mix` |
| `Edge` | Node that acts as both gateway and mailbox | a request enters through an operator different from the mailbox's one (SW-013) | `sigylowire-node` |
| Flow | Sequence of slots in a single direction between two contacts | never visible on the network | `sigylomail-client` |
| Dummy flow | Flow that the client writes and reads by itself | to the mailbox it is identical to a real one, deletions included (SW-082) | `sigylomail-client` |
| `ReplyCard` | QR code with which the replier answers an in-person invitation: secret `conf` and hash of the replier's keys | one per invitation, never on the network; `conf` never enters a backup (SW-140, SW-142) | `sigylomail-client` |
| `PendingContact` | Contact from a remote invitation, safety code not yet confirmed | has no operation for writing; mail received is held; becomes a `Contact` only through the user's confirmation, or is closed (SW-143, SW-144) | `sigylomail-client` |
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
