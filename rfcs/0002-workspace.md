# RFC 0002: SigyloWire Cargo workspace

| | |
|---|---|
| Status | Draft. Written: `sigylowire-core`; in `sigylowire-mix`, the layers of requests and responses; in `sigylomail-client`, the invitation up to the session it opens and the E2E session; in `sigylowire-crypto`, the cryptographic ports of all of them. The rest is only designed. Nothing has an independent audit |
| Date | 2026-12-29 |
| Scope | Crates, dependencies, `unsafe` boundaries, traits and libraries |
| Takes precedence | [RFC 0001](0001-sigylowire-v0.1.md) on the protocol, [RFC 0003](0003-e2e-session.md) on the E2E session, the code on signatures already written |

SigyloWire is an asynchronous messaging protocol, similar to email, that also aims to hide who writes to whom and when. How far it succeeds, and against whom, is stated in §3 and §16 of [RFC 0001](0001-sigylowire-v0.1.md). Messages cross a **mixnet**, that is, three nodes that delay and shuffle the frames, and wait in **blind mailboxes**, which store encrypted blobs without knowing sender or recipient. SigyloMail is the client.

This document says how the Rust code is divided and why. It may also help those who design other protocols with a lot of cryptography and little trust in the network.

**It is not ready to protect real people.** No part has had an independent audit.

## 1. The decisions in brief

1. **Domains are pure.** Format, rules and state machines know nothing of network, disk, clock or cryptographic libraries. Time and randomness arrive as arguments, so a test reproduces any execution.
2. **Cryptography sits behind ports.** A port is a trait declared by the domain that needs it. A single crate implements them with existing libraries.
3. **Zero `unsafe` in our code**, enforced by the compiler.
4. **Types make the most serious mistakes hard**: skipping the anti-replay check or asking for two slots together cannot be expressed. What types do not guarantee is left to the tests.

## 2. Structure

The shape is called *Rosette* and comes from [Sigylo](https://github.com/pietrangelo/Sigylo): domains at the centre, adapters around them, shells that only connect. The full rules are in [`rosette.md`](../.claude/skills/sigylowire/references/rosette.md) and in CI they are checked by [`architecture-guard`](../tools/architecture-guard/src/lib.rs).

```mermaid
flowchart TB
    subgraph shells
        node[sigylowire-node]
        cli[sigylomail-cli]
    end
    subgraph adapters
        runtime[sigylowire-runtime]
        crypto[sigylowire-crypto]
    end
    subgraph domains
        mailbox[sigylowire-mailbox]
        mix[sigylowire-mix]
        client[sigylomail-client]
        core[sigylowire-core]
    end
    node --> runtime & crypto
    cli --> runtime & crypto
    runtime --> mailbox & mix & client
    crypto --> mailbox & mix & client
    mailbox & mix & client --> core
```

The arrow goes from what depends to what it depends on. For readability, the direct arrows from the outer levels to `core` are missing.

- An adapter does not depend on another adapter: `runtime` does not know which cryptography is there, and vice versa. The shell joins them.
- `mailbox` does not depend on `mix`: it receives commands already extracted from the frame. An error in the mixnet does not enter the logic of the mailboxes.

## 3. The crates

| Crate | Role | Responsibility | Does not do |
|---|---|---|---|
| `sigylowire-core` | domain | Layout, strict parsing, padding, epoch window, node ingress, anti-replay filter, shared types | Network, clock, encryption |
| `sigylowire-mix` | domain | Builds and removes layers, SURBs (single-use reply blocks), delays, cover traffic, route selection, epoch document | Open connections, read the time |
| `sigylowire-mailbox` | domain | Deposit, reading, deletion at midnight, quotas, expiries, tokens already spent | Know senders, clients or IP addresses |
| `sigylomail-client` | domain | Contacts, E2E session, slots, real and dummy flows, fragmentation, sending states, encrypted store | Talk to network or disk |
| `sigylowire-crypto` | adapter | Implements the cryptographic ports of the domains | Choose routes or times, save to disk |
| `sigylowire-runtime` | adapter | Transport, clock, stores; runs the domains | Decide protocol rules |
| `sigylowire-node` | shell | Configuration, start-up, orderly shutdown | Logic |
| `sigylomail-cli` | shell | User commands, passphrase | Logic |
| `sigylowire-testkit` | tool | Simulated network, deterministic time and randomness, adversary | Enter the binaries |

Only `runtime` is asynchronous. `testkit` is a separate crate and not a Cargo feature: a feature can be activated by unification in production too, and would bring a predictable random generator with it.

Only four libraries enter the domain: `thiserror`, `subtle`, `zeroize` and the traits of `rand_core`. They do no I/O and contain no primitives.

Three boundaries deserve attention.

- **The ratchet is not enough by itself.** The header of an E2E envelope contains the ratchet key and the counters in the clear. The mailbox would see them and link the slots of a conversation. For this reason every blob has a second layer of encryption, with a key derived from the slot.
- **The mailbox always replies with the same shape.** The detailed error variants stay in the process. Only the outcomes of RFC 0001, §8, go out, all of the same size.
- **The mailbox is not blind to everything.** It sees whether a slot contains a blob. The client therefore also follows dummy flows, which it fills itself through the mixnet (SW-082). Private information retrieval (PIR) would hide which slot is read, but it is outside v0.1.

## 4. `unsafe`, keys and panics

**Zero `unsafe` in our code, without exceptions in v0.1.** `unsafe_code = "forbid"` cannot be turned off with a local `allow`. It does not, however, cover the dependencies, where `unsafe` exists anyway:

| Where | Reason |
|---|---|
| Cryptographic primitives | Vector instructions |
| `zeroize` | Volatile writes, which the compiler cannot eliminate |
| `tokio`, `redb` | Asynchronous runtime, file access |
| `aws-lc-rs`, through `rustls` | Cryptographic library in C |

In CI, `cargo-deny` checks their security advisories, licences and sources, not the use of `unsafe`.

The only foreseeable exception is locking keys in RAM with `mlock`. If it is needed, it will go in a dedicated crate, with a safe API and a review of its own. Parsing does not need it: the frame has fixed positions, and `split_first_chunk` and arrays are enough.

**Keys.**

- A different type for every use: the header key cannot end up in the encryption of the payload.
- No derive of `Clone`, `Copy`, `PartialEq` or serde. `Debug` is written by hand and does not show the value.
- Every secret wipes itself on drop. Comparisons only with `subtle`.
- Single-use keys and blocks are passed by value where the protocol allows it: a second use does not compile.

`zeroize` does not reach the copies left by the compiler on the stack, those inside the libraries, swap and dumps. Deleting a row from the database does not guarantee that it disappears from an SSD. These are declared limits, not solved ones.

**Panics.** `unwrap`, `expect`, `panic!`, direct indexing and unchecked arithmetic are lint errors. The release profile uses `panic = "unwind"`: with `abort` the destructors that wipe the keys do not run. Every mutable state belongs to a single task, without shared `Mutex`es and therefore without locks held across an `.await`. If a task panics, `runtime` restarts it from the saved state. For the node the rule of SW-042 applies: if the replay set is not intact, the epochs already opened stay closed.

## 5. Traits already written

The code is the source. Here there is only the map.

| Port | Defined in | Implemented by | Guarantee |
|---|---|---|---|
| `FrameOpener` | [`core`](../crates/sigylowire-core/src/application/ports.rs) | `mix` | Returns nothing if the header is not authentic |
| `ReplayGuard` | `core` | memory in `core`, disk in `runtime` | Checks and inserts in a single operation |
| `EpochLog` | `core` | `runtime` | Remembers across restarts the highest epoch ever opened |
| `EpochKeys` | `core` | `mix` | Only one private key per epoch |
| `HybridKem` | [`mix`](../crates/sigylowire-mix/src/application/ports.rs) | `crypto` | X-Wing hybrid KEM, already combined by the library |
| `KeyDerivation` | `mix` | `crypto` | Different labels give independent results |
| `HeaderCipher` | `mix` | `crypto` | Verifies the MAC before decrypting |
| `PayloadCipher` | `mix` | `crypto` | One changed bit makes the whole payload random |

**The order at ingress is in the type.** `open_header` does not return the routing instructions, but an `Opened` that keeps them closed. The only way to obtain them is `accept`, which first registers the tag in the anti-replay filter. Forgetting the check does not compile.

```rust,ignore
let opened = opener.open_header(&frame)?;        // authenticates the header
let instructions = opened.accept(&mut guard)?;   // refuses replays
let action = opener.open_payload(instructions, &frame)?;
```

The filter is an exact set with a capacity per epoch. A Bloom filter would silently discard legitimate messages. When the set is full it refuses the new frame, it does not forget the old ones.

**The way back is in the types too.** The mailbox receives a closed `Delivery`: `into_parts` checks the epoch of the SURB and only then gives command, SURB and body. `respond` consumes the SURB, so a second response does not compile. `PendingReplies` removes the keys before opening.

```rust,ignore
let (surb, pending) = builder.surb(epoch, &way_back, session, rng)?;   // client
replies.expect(pending)?;                                              // before sending
let RequestParts { command, surb, body } = delivery.into_parts()?;     // mailbox, SW-047
let frame = builder.respond(surb, &response)?;
let opened = replies.open(now, &deliver_frame);                        // client, once
```

That the first hop of the SURB is an L1 mix must be checked by the node, which has the epoch document.

`KeyDerivation` is in `mix` because today it is the only one that uses it. It will move to `core`, where `rosette.md` already places it, when `mailbox` also has to derive slots.

## 6. Planned traits

Except the invitation and the E2E session in §6.4, which are written, they are not all code yet: the signatures of what is missing may change when the first test is written. Simple types not defined here are omitted.

### 6.1 Rights over slots, in `sigylowire-core`

A slot is a single-use place in a mailbox. Whoever deposits and whoever deletes each reveal a different secret.

```rust
/// Revealed by DEPOSIT.
pub struct WriteCap { pub secret: Zeroizing<[u8; 32]>, pub delete_hash: [u8; 32] }
/// Revealed by ACK_DELETE.
pub struct DeleteCap { pub secret: Zeroizing<[u8; 32]>, pub write_hash: [u8; 32] }

/// Slot that can be written to. The field is private: it is obtained only from a `WriteCap`.
pub struct WriteSlot(SlotId);
/// Slot that can be deleted. It is obtained only from a `DeleteCap`.
pub struct DeleteSlot(SlotId);
impl WriteSlot { pub fn id(&self) -> &SlotId { &self.0 } }
impl DeleteSlot { pub fn id(&self) -> &SlotId { &self.0 } }

pub trait CapabilitySlot {
    type Slot;
    /// The slot this right refers to.
    fn slot(&self, kdf: &impl KeyDerivation) -> Self::Slot;
}
```

The mailbox **derives** the slot from the right it receives, without an "authorised or not" comparison: a wrong secret only points to another slot. The store accepts `WriteSlot` and `DeleteSlot`, so whoever knows only a `SlotId`, such as a reader, cannot write or delete.

### 6.2 Mixnet, in `sigylowire-mix`

```rust
/// Comes before every private-key operation. A new link starts from zero credit.
pub trait LinkLimiter {
    fn admits(&mut self, now: MonoTime, from: LinkId) -> bool;
}

/// Holds frames back and releases them. Changing strategy does not change the node.
pub trait MixStrategy {
    /// `false` if the pool, or that link's quota, is full: the frame is discarded.
    fn admit(&mut self, now: MonoTime, from: LinkId, item: Forward) -> bool;
    fn release(&mut self, now: MonoTime, rng: &mut dyn CryptoRng, out: &mut Vec<Forward>);
    fn next_deadline(&self) -> Option<MonoTime>;
}

/// With no mail queued, `Deposit` writes a dummy flow.
pub enum Emission { Deposit, Read }

/// One instance per gateway. The signature does not expose the state of the queue.
/// That the timings do not depend on it is verified by the test of SW-080.
pub trait CoverSchedule {
    fn next(&mut self, now: MonoTime, rng: &mut dyn CryptoRng) -> (MonoTime, Emission);
}

/// Chooses the three mixes. It receives neither gateway nor mailbox: if the choice depended on them,
/// the mailbox could derive the client's gateways (SW-010).
pub trait MixSelector<K> {
    fn select(&self, epoch: Epoch, rng: &mut dyn CryptoRng) -> Option<[MixHop<K>; 3]>;
}

/// A single authority: valid only if both its signatures are, classical and post-quantum.
/// The caller counts the **distinct** authorities: 4 out of 5 are needed (SW-024).
pub trait SignatureVerifier {
    fn verify(&self, authority: AuthorityId, context: &'static [u8], message: &[u8], signature: &[u8]) -> Result<(), AuthenticationFailed>;
}
```

Here the signature itself is a defence: what a component must not know does not appear among its arguments. This reduces mistakes, it does not rule them out: an implementation can always keep one reference too many.

### 6.3 Mailbox, in `sigylowire-mailbox`

```rust
/// The first three reply OK, the others REFUSED. Only `Stored` consumes the token.
pub enum Deposited { Stored, AlreadyStored, Deleted, SlotTaken, TokenSpent, Full }

/// Every method is a transaction, durable when it returns.
pub trait MailboxStore {
    type Error: core::error::Error;
    /// Spends the token and writes the blob together: never one without the other.
    /// Until midnight a slot due for deletion still counts as occupied: `Deleted` only afterwards.
    fn deposit(&mut self, today: SlotDay, spend: Nullifier, slot: WriteSlot, blob: Blob, expires: SlotDay)
        -> Result<Deposited, Self::Error>;
    /// Does not delete: the response can be lost on the way back.
    fn read(&self, slot: &SlotId, today: SlotDay) -> Result<Option<Blob>, Self::Error>;
    /// The blob stays readable until midnight UTC, then a mark remains until expiry.
    /// On a slot never written it saves nothing and reports the same outcome.
    fn delete_from_tomorrow(&mut self, slot: &DeleteSlot, today: SlotDay) -> Result<(), Self::Error>;
    /// Frees the space of what has expired. Returns how many slots it removed.
    fn purge(&mut self, today: SlotDay) -> Result<u64, Self::Error>;
}

/// Limits per node and day. There are none per user: the node sees no users.
pub trait QuotaPolicy {
    fn admits(&self, stored: u64, deposited_today: u64) -> bool;
}

/// Anonymous credential, valid for one mailbox and one day. Only a single-use identifier remains.
pub trait TokenVerifier {
    fn verify(&self, mailbox: NodeId, day: SlotDay, token: &Token) -> Result<Nullifier, AuthenticationFailed>;
}

/// Reserve measure against spam: the difficulty starts from zero and is set by the epoch document.
pub trait WorkVerifier {
    fn verify(&self, challenge: &WorkChallenge, effort: u32, proof: &WorkProof) -> bool;
}
```

An immediate deletion would tell whoever wrote the slot at what time the mail was collected (SW-062). `read` and `deposit` receive the current day, so the effect at midnight does not depend on when `purge` runs.

### 6.4 Client, in `sigylomail-client`

```rust
/// Slots of a flow for a single day.
pub trait SlotChain: Sized {
    /// Secret seed used to choose the two mailboxes of message `index`.
    fn placement(&self, kdf: &impl KeyDerivation, index: u32) -> Result<PlacementSeed, SuiteFailure>;
    /// Rights and blob key for message `index` in that mailbox.
    /// Two slots cannot be linked, not even between the replicas of the same message.
    fn slot(&self, kdf: &impl KeyDerivation, index: u32, mailbox: NodeId) -> Result<SlotSecrets, SuiteFailure>;
    /// The previous day stays valid as long as it is needed, then it is destroyed separately (SW-053).
    fn next_day(&self, kdf: &impl KeyDerivation) -> Result<Self, SuiteFailure>;
    /// New root from the activation day of the RESEED, with the 32 bytes received (RFC 0001, §7.4).
    fn reseed(&self, kdf: &impl KeyDerivation, fresh: Zeroizing<[u8; 32]>) -> Result<Self, SuiteFailure>;
}
pub struct SlotSecrets { pub write: WriteCap, pub delete: DeleteCap, pub blob: BlobKey }

/// The key is single-use. `seal` also mixes in fresh randomness.
pub trait BlobCipher {
    fn seal(&self, key: BlobKey, ad: &[u8], blob: &mut Blob, rng: &mut dyn CryptoRng) -> Result<(), SuiteFailure>;
    fn open(&self, key: BlobKey, ad: &[u8], blob: &mut Blob) -> Result<(), AuthenticationFailed>;
}

/// Token collection: the issuer signs blindly.
/// `finish` refuses a key other than the one in the epoch document (SW-090).
pub trait TokenRequester {
    type Pending;
    fn request(&self, mailbox: NodeId, day: SlotDay, rng: &mut dyn CryptoRng) -> (Self::Pending, Vec<u8>);
    fn finish(&self, pending: Self::Pending, response: &[u8]) -> Result<Token, AuthenticationFailed>;
}
pub trait WorkSolver {
    fn solve(&self, challenge: &WorkChallenge, effort: u32, rng: &mut dyn CryptoRng) -> WorkProof;
}

/// The store receives only `RowKey` (an HMAC) and `SealedRow` (encrypted and padded).
pub trait ClientStore {
    type Error: core::error::Error;
    type Tx<'a>: StoreTx<Error = Self::Error> where Self: 'a;
    fn get(&self, table: Table, key: &RowKey) -> Result<Option<SealedRow>, Self::Error>;
    fn begin(&mut self) -> Result<Self::Tx<'_>, Self::Error>;
}
/// Without `commit` nothing remains.
pub trait StoreTx {
    type Error;
    fn put(&mut self, table: Table, key: RowKey, row: SealedRow) -> Result<(), Self::Error>;
    fn delete(&mut self, table: Table, key: &RowKey) -> Result<(), Self::Error>;
    fn commit(self) -> Result<(), Self::Error>;
}
/// Key of the store, derived from a passphrase.
pub trait KeyVault {
    type Error: core::error::Error;
    fn unlock(&self, passphrase: Zeroizing<String>) -> Result<StoreKey, Self::Error>;
}

/// A single slot per request. `FlowId` is a local index and does not say whether the flow is a dummy.
pub enum Read {
    Fetch { flow: FlowId, at: SlotRef, slot: SlotId },
    AckDelete { at: SlotRef, cap: DeleteCap },
    EpochSync { mailbox: NodeId },
}
pub struct SlotRef { pub day: SlotDay, pub index: u32, pub mailbox: NodeId }

pub trait ReadPlanner {
    /// Always returns a read, never "nothing to do". The mailbox never belongs
    /// to the same operator as the gateway (SW-013).
    fn next(&mut self, gateway: NodeId, today: SlotDay, now: MonoTime, rng: &mut dyn CryptoRng) -> Read;
    /// The only way to queue the ACK_DELETEs: one per replica, with independent delays.
    /// Called only after opening the blob and completing the save.
    fn opened(&mut self, flow: FlowId, replicas: [SlotRef; 2], now: MonoTime, rng: &mut dyn CryptoRng);
}
```

- **Saving.** Session state, slot index and outgoing blobs are saved in the same transaction, before sending (SW-052).
- **ACK_DELETE.** It is sent only after an opened blob, on real and dummy flows (SW-061). After an empty read it could delete a blob that arrived in the meantime. If the save fails, the client suspends all traffic, as if it were offline: a missing ACK_DELETE would reveal which flows are real. This suspension is a proposal: RFC 0001 does not provide for it yet, and the gateway sees it.
- **Dummy flows.** Their resemblance to real ones is approximate. A mailbox that observes for a long time can draw a statistical clue from it: this is limit L3 of RFC 0001.

#### The invitation

`sigylomail-client` also owns the codes and the rules of [RFC 0001, §7.2](0001-sigylowire-v0.1.md#72-invitation), up to the [contact](#the-contact) that an invitation opens. The flows are not written yet. The secret types have the form described below for the session.

**Where it lives.** Crate `sigylomail-client`, module `invitation` in both rings. `src/core/invitation/` holds the sizes, the day rules, the fields of the two codes, the digits of the safety code and the refusals. `src/application/invitation/` holds the ports (`ports.rs`), what needs one to read or write a code (`codes.rs`), the two sides (`inviter.rs`, `replier.rs`) and the doubles (`fakes.rs`). `lib.rs` re-exports everything with `pub mod invitation`. `sigylowire-crypto` implements `InvitationSchedule` for `ClientSuite`. Keys, blocks and envelopes are those of the session.

| Types | Bytes | Form |
|---|---|---|
| `InvitationSecret` (`inv`), `InviterRandom` (`ra`), `CardSecret` (`conf`), `InvitationFlowSecret` (`pinv`) | 32 | secret |
| `CardDigest` | 32 | public |

**Ports.**

```rust
/// The digests and derivations of RFC 0001, §7.2, one method each. The labels are written only in the implementer.
pub trait InvitationSchedule {
    fn invitation_checksum(&self, head: &[u8; INVITATION_HEAD_LEN]) -> [u8; 4];
    /// Over the bytes of the block as they came, before anyone parses them.
    fn auth_hash(&self, version_and_flags: [u8; 2], expiry: SlotDay, ra: &InviterRandom, block: &[u8; BLOCK_LEN]) -> AuthHash;
    fn card_digest(&self, identity: &DhPublic, ephemeral: &DhPublic) -> CardDigest;
    fn card_checksum(&self, head: &[u8; CARD_HEAD_LEN], auth: &AuthHash) -> [u8; 4];
    /// `oob_secret` in person. Neither `IssuedInvitation` nor `Replier` hands it out.
    fn in_person_secret(&self, inv: &InvitationSecret, conf: &CardSecret) -> OobSecret;
    /// `pinv`.
    fn flow_secret(&self, inv: &InvitationSecret) -> InvitationFlowSecret;
    /// The 60 bytes `t` of the safety code (SW-133).
    fn safety_bytes(&self, th: &TranscriptHash) -> Result<[u8; 60], SuiteFailure>;
}

/// One transaction of one invitation, with the same promise as `SessionStore`: all, or `Err` and nothing.
pub trait InvitationStore {
    type Error: core::error::Error;
    fn commit(&mut self, change: InvitationChange<'_>) -> Result<(), Self::Error>;
    /// What the replier has already done with the invitation that has this `pinv` (SW-140).
    /// An error is never reported as `None`.
    fn known(&self, flows: &InvitationFlowSecret) -> Result<Option<Known>, Self::Error>;
}
/// `Answered`: with the record of the card, until the first valid message of the inviter. Never if remote.
pub enum Known { Prepared(Record), Answered(Option<Record>) }
pub enum InvitationChange<'a> {
    Issued(&'a Record),
    CardScanned(&'a Record),
    /// Delete the record: only these two remain (SW-141).
    Cancelled { flows: &'a InvitationFlowSecret, expiry: SlotDay },
    /// Keys, `conf` and invitation of the replier, before any card is shown (SW-140).
    /// The card, only in person, is a record apart: `ContactEffect::Replied` deletes the replier and leaves it.
    /// The store deletes it with the first valid message of the inviter and, like the replier,
    /// in any case at the end of the day after the expiry day (SW-142).
    Prepared { flows: &'a InvitationFlowSecret, replier: &'a Record, card: Option<&'a Record> },
}
```

**Codes.**

```rust
pub enum Mode { Remote, InPerson }
pub enum Source { Camera, Other }

/// What the QR code or the link carries: 74 bytes.
impl Invitation {
    /// Length, checksum, version, flags, expiry day not below 30. One error for every cause.
    pub fn parse(suite: &impl InvitationSchedule, bytes: &[u8]) -> Result<Self, MalformedInvitation>;
    pub fn encode(&self, suite: &impl InvitationSchedule) -> Box<Zeroizing<[u8; INVITATION_LEN]>>;
    pub fn mode(&self) -> Mode;
    pub fn expiry(&self) -> SlotDay;
    /// `D0`.
    pub fn first_day(&self) -> SlotDay;
}
/// 69 bytes. `auth` tells the card of another invitation apart.
impl ReplyCard {
    pub fn parse(suite: &impl InvitationSchedule, bytes: &[u8], auth: &AuthHash) -> Result<Self, MalformedCard>;
    pub fn encode(&self, suite: &impl InvitationSchedule, auth: &AuthHash) -> Box<Zeroizing<[u8; REPLY_CARD_LEN]>>;
}
/// `Display` shows 12 groups of 5 digits.
impl SafetyCode {
    pub fn of(suite: &impl InvitationSchedule, th: &TranscriptHash) -> Result<Self, SuiteFailure>;
    pub fn digits(&self) -> &[u8; 60];
}
```

**The inviter.** `issue` and `scan` save inside: there is no unsaved invitation to show. A contact comes out only of a `commit`.

```rust
impl IssuedInvitation {
    /// Draws, then saves. Fills of `rng`, in order: `inv`, `ra`, then those of `InvitationKeys`.
    pub fn issue<S: InvitationSchedule + DiffieHellman + SessionKem, T: InvitationStore>(suite: &S, store: &mut T,
        mode: Mode, expiry: SlotDay, today: SlotDay, rng: &mut impl CryptoRng) -> Result<Self, IssueError<T::Error>>;
    pub fn invitation(&self) -> &Invitation;
    /// `ra ‖ block`, the same bytes every time (SW-131). It carries `ra`, so it is wiped.
    pub fn offer(&self) -> Box<Zeroizing<[u8; OFFER_LEN]>>;
    /// In order: day, mode, source, card. The first card is saved, the same one changes nothing,
    /// a different one ends the invitation (SW-141).
    pub fn scan<T: InvitationStore>(self, suite: &impl InvitationSchedule, store: &mut T, card: &[u8], source: Source,
        today: SlotDay) -> Result<Scanned, ScanError<T::Error>>;
    /// In order: day, a card scanned, envelope of step 0, its keys against the card, `Session::accept`.
    /// All on the same bytes.
    pub fn accept<S: InvitationSchedule + SessionSuite>(self, suite: &S, message: &[u8], today: SlotDay)
        -> Result<AcceptedReply, Unaccepted<RefusedReply>>;
    /// The day after the expiry day has ended: the keys must go, and no card or reply is taken (SW-132).
    pub fn is_over(&self, today: SlotDay) -> bool;
    pub fn import(record: &Record) -> Result<Self, CorruptRecord>;
}
pub enum IssueError<E> { Expiry(InvalidExpiry), Store(E) }
pub enum Scanned { Ready(IssuedInvitation), Cancelled }
/// `Debug` shows only the cause, here and in the errors below.
pub enum ScanError<E> {
    Refused { invitation: IssuedInvitation, cause: CardRefusal },
    /// Still without a card.
    NotSaved { invitation: IssuedInvitation, error: E },
    /// The invitation has ended, but the store still has it.
    NotCancelled { cancellation: Cancellation, error: E },
}
pub enum CardRefusal { Over, Remote, NotFromCamera, Malformed }
/// Holds only `pinv` and the expiry day.
impl Cancellation {
    pub fn commit<T: InvitationStore>(self, store: &mut T) -> Result<(), NotCancelled<T::Error>>;
}
pub struct NotCancelled<E> { pub cancellation: Cancellation, pub error: E }

/// `Suite`: a library failed, so nobody knows whether the reply is genuine. No ACK_DELETE: it is tried again.
pub enum RefusedReply { Over, NoCardYet, NotTheCard, NotAReply, Handshake(Refusal), Suite(SuiteFailure) }
/// The transaction is `ContactEffect::Accepted`. The content is `None` if the contact is pending,
/// and otherwise as from `Contact::receive`.
impl AcceptedReply {
    pub fn commit<T: ContactStore>(self, store: &mut T) -> Result<(Opened, Option<Content>), Unaccepted<T::Error>>;
}
/// The invitation as it was: a reply that is refused, or not saved, does not consume it.
pub struct Unaccepted<E> { pub invitation: IssuedInvitation, pub error: E }
```

**The replier.**

```rust
impl ReceivedInvitation {
    pub fn open(suite: &impl InvitationSchedule, bytes: &[u8], source: Source, today: SlotDay)
        -> Result<Self, RefusedInvitation>;
    pub fn mode(&self) -> Mode;
    /// Outside `D0`..=expiry day it does nothing. Then it asks the store, draws, saves: a `Replier`,
    /// and so a card, exists only after the save.
    /// Fills of `rng`, in order: those of `ReplierKeys`, then `conf` if in person.
    pub fn prepare<S: InvitationSchedule + DiffieHellman, T: InvitationStore>(self, suite: &S, store: &mut T,
        today: SlotDay, rng: &mut impl CryptoRng) -> Result<Preparation, PrepareError<T::Error>>;
}
/// `Ready`: new keys, or those of the first scan. `Answered`: never prepared again (SW-132),
/// with the first card as long as the store has it (SW-142).
pub enum Preparation { Ready(Replier), Answered(Option<ShownCard>) }
/// `Conflicting`: the store has this `inv` with another mode, expiry day or `auth_hash`. The first one stays.
/// After the reply only `auth_hash` is compared, while the card is saved: its record has no other field.
pub enum PrepareError<E> { OutOfDays, Store(E), Corrupt(CorruptRecord), Conflicting }
pub enum RefusedInvitation { Malformed, NotFromCamera, OutOfDays }

impl Replier {
    /// `None` if remote. The same bytes every time, after a restart too (SW-140).
    pub fn card(&self, suite: &impl InvitationSchedule) -> Option<Box<Zeroizing<[u8; REPLY_CARD_LEN]>>>;
    /// One message read in `inv/A`. In order: days, length, marker, `auth_hash` in constant time, and only then
    /// the block and `Session::reply`. The first message is always filler (SW-143).
    /// Draws nothing before `auth_hash` matches, then 16 bytes for the filler, then what `Session::reply` draws.
    pub fn reply<S: InvitationSchedule + SessionSuite>(self, suite: &S, message: &[u8], today: SlotDay,
        rng: &mut impl CryptoRng) -> Result<Answer, Unanswered>;
    /// Refuses a card that is not that of the saved keys.
    pub fn import(suite: &impl InvitationSchedule, record: &Record) -> Result<Self, CorruptRecord>;
}
/// `Used` is only a notice (SW-148).
pub enum Answer { Used(Replier), Reply(UnsavedReply) }
/// The transaction is `ContactEffect::Replied`. If the save fails, the replier is read again from the store.
impl UnsavedReply {
    pub fn commit<T: ContactStore>(self, store: &mut T) -> Result<(Opened, Envelope, Option<ShownCard>), T::Error>;
}
/// The reply card with the `auth_hash` of its invitation, without keys and without `inv`: it can be shown
/// after the reply too (SW-142).
impl ShownCard {
    /// The same bytes as `Replier::card`.
    pub fn encode(&self, suite: &impl InvitationSchedule) -> Box<Zeroizing<[u8; REPLY_CARD_LEN]>>;
    pub fn import(record: &Record) -> Result<Self, CorruptRecord>;
}
/// The replier as it was. `Session::reply` consumes the keys even when it fails, so it gets a copy, wiped with the attempt.
pub struct Unanswered { pub replier: Replier, pub cause: RefusedOffer }
pub enum RefusedOffer { OutOfDays, Malformed, NotAuthentic, Handshake(ReplyError) }
```

**What the transaction does not carry yet.** The roots of the flows need `ra` and `oob_secret` too (RFC 0001, §7.2), and `ContactEffect` has only `flow_seed`. `ContactEffect::Accepted` also lacks what SW-138 keeps of the invitation: `pinv`, the expiry day and the digest of the accepted reply. How they reach the transaction is decided with the flows.

#### The contact

What an invitation opens is a contact, never a bare `Session`: pending if the invitation was remote, confirmed if in person (SW-143). A pending contact is a type of its own, without an operation for writing user content. Roots of the flows, deposits, marker, reads, notices (SW-145 to SW-148) and fragments (SW-072, SW-073) are not written yet.

**Where it lives.** Crate `sigylomail-client`, module `contact` in both rings. `src/core/contact/` holds the content of RFC 0001, §9.3 (`content.rs`), and the status with its limit (`status.rs`). `src/application/contact/` holds the port (`ports.rs`), the types below (`machine.rs`), what turns the transaction of the session into that of the contact (`bridge.rs`) and the doubles (`fakes.rs`). `lib.rs` re-exports everything with `pub mod contact`.

```rust
pub enum ContentKind { Mail = 1, Reseed = 2, Confirmations = 3, Filler = 4 }
/// `msg_id`, 16 bytes.
pub struct MessageId(/* … */);
/// The 4096 bytes of RFC 0001, §9.3, in a single fragment. No `Clone`, no `==`.
impl Content {
    /// Refuses more than 8 confirmations or 3936 bytes, and any data in `Confirmations` and `Filler`.
    pub fn new(kind: ContentKind, id: MessageId, confirmed: &[MessageId], data: &[u8]) -> Result<Self, InvalidContent>;
    /// One error for every cause.
    pub fn parse(plaintext: &Plaintext) -> Result<Self, MalformedContent>;
    pub fn encode(&self) -> Plaintext;
    pub fn kind(&self) -> ContentKind;
    pub fn id(&self) -> &MessageId;
    pub fn confirmed(&self) -> &[MessageId];
    pub fn data(&self) -> &[u8];
}

/// One transaction of one contact, with the same promise as `SessionStore`: all, or `Err` and nothing.
/// It removes duplicates (SW-119): mail with a `msg_id` already held or delivered for this contact is neither
/// stored nor shown again, until the contact is closed. State and ACK_DELETEs go on as always.
/// It also processes the confirmations of every message, whatever its kind, duplicates included: they count only
/// for mail sent to this contact, more than once is as once, and those that match nothing are ignored.
pub trait ContactStore {
    type Error: core::error::Error;
    fn commit(&mut self, change: ContactChange<'_>) -> Result<(), Self::Error>;
}
pub enum ContactChange<'a> {
    /// The record holds the session too.
    Saved { contact: &'a Record, effect: ContactEffect<'a> },
    /// Delete contact, roots, queue and held content. The requests of SW-088 stay (SW-144).
    /// After `NotReceived::Over` the ACK_DELETEs of that blob are queued here, never before.
    Closed,
}
/// As the `Effect` with the same name, with the message already judged.
pub enum ContactEffect<'a> {
    Replied { envelope: &'a Envelope, th: &'a TranscriptHash, flow_seed: &'a FlowSeed },
    Accepted { message: Disposition<'a>, th: &'a TranscriptHash, flow_seed: &'a FlowSeed },
    Sent { envelope: &'a Envelope },
    DepositedAgain { envelope: &'a Envelope },
    /// The ACK_DELETEs are queued in the same way whatever the message is (SW-061).
    Received { message: Disposition<'a> },
    NewDay,
    /// Deliver what is held, in the order it came.
    Confirmed,
}
/// Decided by the domain, never by the store. Mail is delivered or held, by the status of the contact.
/// The other kinds are `Protocol`. What is not a content is dropped.
pub enum Disposition<'a> {
    /// Confirmed to the sender also when it is a duplicate: the first confirmation may be lost.
    Deliver { id: &'a MessageId, content: &'a Content },
    Hold { id: &'a MessageId, content: &'a Content },
    Protocol(&'a Content),
    Drop,
}

/// The mode of the invitation decides, not the caller.
pub enum Opened { Pending(PendingContact), Confirmed(Contact) }
impl Opened {
    /// Refuses a limit before the day of the session, or more than 45 days after it (`D0` to the limit).
    pub fn import(record: &Record) -> Result<Self, CorruptRecord>;
}

/// After the limit, `expiry day + 15`, every operation with `today` answers `Over`, except `new_day`, which closes.
/// The last day seen is kept in memory: an earlier one does not reopen the contact.
impl PendingContact {
    /// Fills of `rng`, in order: 16 bytes, then those of `Session::send`.
    pub fn filler<S: SessionSuite, T: ContactStore>(&mut self, suite: &S, store: &mut T, today: SlotDay,
        rng: &mut impl CryptoRng) -> Result<Envelope, ContactError<SendError, T::Error>>;
    pub fn deposit_again<T: ContactStore>(&mut self, store: &mut T, today: SlotDay)
        -> Result<Option<Envelope>, ContactError<SendError, T::Error>>;
    /// Never says what came. After the limit the message is not opened, and only a `Closing` is left.
    pub fn receive<S: SessionSuite, T: ContactStore>(self, suite: &S, store: &mut T, message: &[u8], today: SlotDay)
        -> Result<Self, NotReceived<T::Error>>;
    /// The peer waits for a message, and a filler is enough (SW-124).
    pub fn reply_due(&self) -> bool;
    /// Takes no day: it answers after the limit too.
    pub fn safety_code(&self, suite: &impl InvitationSchedule) -> Result<SafetyCode, SuiteFailure>;
    pub fn confirm<T: ContactStore>(self, store: &mut T, today: SlotDay) -> Result<Contact, NotConfirmed<T::Error>>;
    pub fn differs<T: ContactStore>(self, store: &mut T) -> Result<Closed, NotClosed<T::Error>>;
    pub fn new_day<T: ContactStore>(self, store: &mut T, today: SlotDay) -> Result<DayBegun, NewDayError<T::Error>>;
}
impl Contact {
    pub fn write<S: SessionSuite, T: ContactStore>(&mut self, suite: &S, store: &mut T, content: &Content,
        rng: &mut impl CryptoRng) -> Result<Envelope, ContactError<SendError, T::Error>>;
    pub fn filler<S: SessionSuite, T: ContactStore>(&mut self, suite: &S, store: &mut T, rng: &mut impl CryptoRng)
        -> Result<Envelope, ContactError<SendError, T::Error>>;
    pub fn deposit_again<T: ContactStore>(&mut self, store: &mut T) -> Result<Option<Envelope>, T::Error>;
    /// RESEED, confirmations and filler come out. `None`: mail, which only the store delivers, or malformed.
    pub fn receive<S: SessionSuite, T: ContactStore>(&mut self, suite: &S, store: &mut T, message: &[u8])
        -> Result<Option<Content>, ReceiveFailure<T::Error>>;
    pub fn reply_due(&self) -> bool;
    pub fn safety_code(&self, suite: &impl InvitationSchedule) -> Result<SafetyCode, SuiteFailure>;
    pub fn new_day<T: ContactStore>(&mut self, store: &mut T, today: SlotDay) -> Result<(), T::Error>;
}
/// `Over` only from a pending contact.
pub enum ContactError<C, E> { Over, Session(C), Store(E) }
/// The ACK_DELETE is due after `Refused`, never after `Suite` or `NotSaved`, and after `Over` only with the closing.
/// After `Suite` the same envelope is tried again.
pub enum NotReceived<E> {
    Refused { contact: PendingContact, error: Refusal },
    Suite { contact: PendingContact, error: SuiteFailure },
    NotSaved { contact: PendingContact, error: E },
    Over { closing: Closing },
}
/// From `Contact::receive`, with the same rule.
pub enum ReceiveFailure<E> { Refused(Refusal), Suite(SuiteFailure), NotSaved(E) }
pub struct NotConfirmed<E> { pub contact: PendingContact, pub error: ConfirmError<E> }
pub enum ConfirmError<E> { Over, Store(E) }
pub enum DayBegun { Pending(PendingContact), Closed(Closed) }
pub enum NewDayError<E> { NotSaved { contact: PendingContact, error: E }, NotClosed { closing: Closing, error: E } }
/// The session is no longer in it.
impl Closing {
    pub fn commit<T: ContactStore>(self, store: &mut T) -> Result<Closed, NotClosed<T::Error>>;
}
pub struct NotClosed<E> { pub closing: Closing, pub error: E }
pub struct Closed { pub unread: Unread }
/// What nobody will read. `Unknown`: nothing was held, but a message came after the limit and was not opened.
pub enum Unread { Nothing, Unknown, Mail }
```

- **Saving.** Every operation saves inside, and gives nothing back before. The session is saved within the record of its contact, in one transaction.
- **No saved form comes out.** `export` is private to the crate for invitation, replier, card, contact and session: a second copy would be a second owner. It stays public for `InvitationKeys` and `ReplierKeys`, which do not save themselves. The store receives every `Record` and can read its bytes: that it makes no other use of them is its duty, not a guarantee of the types.
- **A late message.** The caller gives the store the ACK_DELETEs of the blob for the transaction of the closing. If they went out before it, a crash together with a clock that went back would lose the mail and leave the contact pending. This is a contract: the types do not enforce it.
- **Data in confirmations and filler** is refused. RFC 0001, §9.3, does not say so: it is a choice of this crate.
- **Still open.** `Session::reply` and `Session::accept` are public: whoever calls them directly gets a session without a contact. A pending contact cannot send types `2` and `3` yet, which SW-143 allows: it comes with RESEED.

#### The E2E session

`sigylomail-client` owns the state machine of [RFC 0003](0003-e2e-session.md): it is domain logic, tested with doubles. Here the signatures are precise, because the tests are written against them.

**Where it lives.** Crate `sigylomail-client`, module `session` in both rings. `src/core/session/` holds values and deterministic rules: `layout.rs` with the sizes and limits of RFC 0003, the types of the table below, `PublicBlock`, `Envelope`, `Refusal`, `Record`. `src/application/session/` holds the ports (`ports.rs`), the use cases and the doubles (`fakes.rs`). `lib.rs` re-exports everything with `pub mod session`. `sigylowire-crypto` implements the four cryptographic ports for one type, `ClientSuite`. `SlotDay(u32)`, with `new` and `get`, is in `sigylowire-core`.

| Types | Bytes | Form |
|---|---|---|
| `DhPublic`, `AuthHash`, `TranscriptHash`, `StepDigest`, `Fresh` | 32 | public: `new([u8; N])`, `as_bytes(&self) -> &[u8; N]`, `Clone`, `Debug`, `PartialEq` |
| `KemPublic`, `KemCiphertext` (1568), `KemField` (1632), `Tag` (32) | in brackets | public: the same, on the heap, except `Tag`. `Tag` has no `PartialEq` |
| `DhSecret`, `DhShared`, `KemShared`, `OobSecret`, `FlowSeed`, `RootKey`, `ChainKey`, `MessageKey`, `FreshRandom` | 32 | secret |
| `KemSeed` (64: `d ‖ z` of FIPS 203), `EnvelopeKeys` (64: `ke ‖ km`), `Plaintext` (4096) | in brackets | secret |

A secret has the form of those already in `sigylowire-mix`: `new(Zeroizing<[u8; N]>)`, `as_bytes(&self) -> &[u8; N]`, on the heap, wiped on drop, `Debug` redacted, no `Clone`, no `PartialEq`.

**Ports.**

```rust
/// X25519. The secret is the 32 bytes before clamping.
pub trait DiffieHellman {
    /// Takes exactly one fill of 32 bytes from `rng`.
    fn generate_dh(&self, rng: &mut impl CryptoRng) -> (DhSecret, DhPublic);
    /// Refuses a result of 32 zero bytes (SW-111).
    fn agree(&self, ours: &DhSecret, theirs: &DhPublic) -> Result<DhShared, NonContributory>;
}

/// ML-KEM-1024. The private key is its seed.
pub trait SessionKem {
    /// Takes exactly one fill of 64 bytes: the seed.
    fn generate_kem(&self, rng: &mut impl CryptoRng) -> (KemSeed, KemPublic);
    /// The modulus check of FIPS 203 (SW-110, SW-123).
    fn check(&self, key: &KemPublic) -> Result<(), InvalidKemPublic>;
    /// Takes exactly one fill of 32 bytes. Repeats the check: a key that fails it is never used.
    fn encapsulate(&self, to: &KemPublic, rng: &mut impl CryptoRng)
        -> Result<(KemCiphertext, KemShared), InvalidKemPublic>;
    /// Never reports an altered ciphertext: it returns another secret.
    fn decapsulate(&self, seed: &KemSeed, ciphertext: &KemCiphertext) -> KemShared;
}

/// The derivations of RFC 0003, §3 to §5, one method each. The labels are written only in the implementer.
pub trait SessionKeySchedule {
    /// `th`. `kem` is the field of step 0: `IK_B ‖ EK_B ‖ ct_0`.
    fn transcript(&self, auth: &AuthHash, block: &PublicBlock, kem: &KemField) -> TranscriptHash;
    /// `RK_h` and `flow_seed`. Extraction and expansion together: `hs` does not come out.
    fn handshake(&self, oob: &OobSecret, secrets: HandshakeSecrets, th: &TranscriptHash)
        -> Result<(RootKey, FlowSeed), SuiteFailure>;
    /// `RK'` and `CK_s`. `prk` does not come out.
    fn root(&self, root: &RootKey, secrets: RootSecrets, context: &RootContext<'_>)
        -> Result<(RootKey, ChainKey), SuiteFailure>;
    /// `CK_{n+1}` and `mk_n`.
    fn chain(&self, chain: &ChainKey) -> Result<(ChainKey, MessageKey), SuiteFailure>;
    fn fresh(&self, key: &MessageKey, rnd: &FreshRandom, plaintext: &Plaintext) -> Result<Fresh, SuiteFailure>;
    /// `ke ‖ km`. The message key ends here.
    fn envelope_keys(&self, key: MessageKey, fresh: &Fresh) -> Result<EnvelopeKeys, SuiteFailure>;
    /// `SHA-256(R_s ‖ kem_s)`.
    fn step_digest(&self, ratchet: &DhPublic, kem: &KemField) -> StepDigest;
}
/// In the order of `ikm`.
pub struct HandshakeSecrets {
    pub identity_prekey: DhShared,  // DH(IK_B, PK_A)
    pub ephemeral_identity: DhShared, // DH(EK_B, IK_A)
    pub ephemeral_prekey: DhShared, // DH(EK_B, PK_A)
    pub kem: KemShared,             // SS_0
}
/// The two forms of `ikm_s`: a root step cannot forget the KEM secret by passing `None`.
pub enum RootSecrets { Classical(DhShared), Hybrid(DhShared, KemShared) }
pub struct RootContext<'a> {
    pub th: &'a TranscriptHash,
    pub step: u32,
    pub ratchet: &'a DhPublic,      // R_s
    pub previous: &'a DhPublic,     // R_{s-1}; PK_A for step 0
    pub kem: &'a KemField,
}

/// ChaCha20 and HMAC-SHA256, encrypt-then-MAC. The keys are single-use and passed by value.
pub trait MessageCipher {
    /// `head` is `envelope[0..1712]`. Returns `c` and `tag`.
    fn seal(&self, keys: EnvelopeKeys, th: &TranscriptHash, head: &[u8; ENVELOPE_HEAD_LEN], plaintext: &Plaintext)
        -> Result<(Box<[u8; PLAINTEXT_LEN]>, Tag), SuiteFailure>;
    /// Verifies the whole tag, in constant time, before decrypting (SW-117).
    fn open(&self, keys: EnvelopeKeys, th: &TranscriptHash, envelope: &Envelope) -> Result<Plaintext, OpenError>;
}
pub enum OpenError { NotAuthentic, Suite(SuiteFailure) }

pub trait SessionSuite: DiffieHellman + SessionKem + SessionKeySchedule + MessageCipher {}
impl<S: DiffieHellman + SessionKem + SessionKeySchedule + MessageCipher> SessionSuite for S {}

/// One transaction of one session. The caller builds it knowing the contact and, for an envelope,
/// the slots and the keys of its two blobs.
pub trait SessionStore {
    type Error: core::error::Error;
    /// Saves the state and carries out the whole effect, durably, or neither.
    /// `Err` means that nothing was saved. If that is not certain, the implementer must not return:
    /// the session is loaded again from the store.
    fn commit(&mut self, change: Change<'_>) -> Result<(), Self::Error>;
}
pub struct Change<'a> { pub state: &'a Record, pub effect: Effect<'a> }
pub enum Effect<'a> {
    /// The replier's reply. Close the envelope in its blobs and save them, save the roots of the flows,
    /// delete the record of the replier with its keys (SW-112). The record of its card stays (SW-142).
    Replied { envelope: &'a Envelope, th: &'a TranscriptHash, flow_seed: &'a FlowSeed },
    /// The first message at the inviter. Save the plaintext and the roots, do the deletions
    /// of SW-138, queue the ACK_DELETE.
    Accepted { plaintext: &'a Plaintext, th: &'a TranscriptHash, flow_seed: &'a FlowSeed },
    /// Close the envelope in its blobs and save them (SW-118).
    Sent { envelope: &'a Envelope },
    /// As `Sent`, for the last envelope in a new slot (SW-119).
    DepositedAgain { envelope: &'a Envelope },
    /// Save the plaintext and queue the ACK_DELETE (SW-122). At the replier, the first one deletes
    /// the record of the card (SW-142).
    Received { plaintext: &'a Plaintext },
    /// Only the state (SW-127).
    NewDay,
}
```

**Values.**

```rust
/// The inviter's block: 1636 bytes, one encoding.
impl PublicBlock {
    pub fn new(identity: DhPublic, prekey: DhPublic, kem: KemPublic) -> Self;
    /// Checks length, version, suite and zero bytes. The modulus check needs a port: `Session::reply` does it.
    pub fn parse(bytes: &[u8]) -> Result<Self, MalformedBlock>;
    pub fn encode(&self) -> Box<[u8; BLOCK_LEN]>;
    pub fn identity(&self) -> &DhPublic;
    pub fn prekey(&self) -> &DhPublic;
    pub fn kem(&self) -> &KemPublic;
}
/// A block covered by an `auth_hash` that matched. `Session::reply` accepts nothing else.
impl VerifiedBlock {
    /// Called only by the invitation module, after the checks of SW-130, and by tests.
    pub fn assume_verified(block: PublicBlock, auth: AuthHash) -> Self;
}

impl Envelope {
    /// The checks of SW-116 that do not need the session: all except the parity of `step`.
    pub fn parse(bytes: &[u8]) -> Result<Self, MalformedEnvelope>;
    pub fn as_bytes(&self) -> &[u8; ENVELOPE_LEN];
    pub fn step(&self) -> u32;
    pub fn pn(&self) -> u32;
    pub fn n(&self) -> u32;
    /// `IK_B` and `EK_B`, only in step 0: the inviter compares them with the reply card (SW-141).
    pub fn replier_keys(&self) -> Option<(DhPublic, DhPublic)>;
}

/// Secret state in its saved form, wiped on drop. Its encoding is ours and never leaves the device.
impl Record {
    pub fn new(bytes: Zeroizing<Box<[u8]>>) -> Self;
    pub fn as_bytes(&self) -> &[u8];
}

pub enum Refusal {
    /// `deposit_again`: our last envelope must go out again, the peer may not have it (SW-124).
    Duplicate { deposit_again: bool },
    Diverged,
}
/// `Suite`: a library failed. It is neither of the two refusals. The state is unchanged and,
/// as when a save fails, no ACK_DELETE is queued: the envelope is tried again. The failure cannot depend on the received bytes: only a derivation
/// or a cipher of fixed length can fail. Any failure that depends on the input is `Diverged`.
pub enum ReceiveError { Refused(Refusal), Suite(SuiteFailure) }
/// `AwaitingReply`: the step is full, nothing was encrypted (SW-119).
pub enum SendError { AwaitingReply, Suite(SuiteFailure) }
pub enum ReplyError { InvalidBlock, Suite(SuiteFailure) }
pub enum Role { Inviter, Replier }
```

**Use cases.** Every one that changes the state returns a candidate, and the candidate gives its result only through `commit`. Dropped, or with a failed `commit`, it leaves the session as it was.

```rust
/// Stage one of the replier: `IK_B` and `EK_B`, before the block. In person they are saved
/// before the reply card is shown (SW-140).
impl ReplierKeys {
    /// `IK_B`, then `EK_B`.
    pub fn generate(suite: &impl DiffieHellman, rng: &mut impl CryptoRng) -> Self;
    pub fn identity(&self) -> &DhPublic;
    pub fn ephemeral(&self) -> &DhPublic;
    pub fn export(&self) -> Record;
    pub fn import(record: &Record) -> Result<Self, CorruptRecord>;
}
/// The three key pairs of the inviter's block, with the day they were made.
impl InvitationKeys {
    /// `IK_A`, `PK_A`, then the ML-KEM seed.
    pub fn generate<S: DiffieHellman + SessionKem>(suite: &S, today: SlotDay, rng: &mut impl CryptoRng) -> Self;
    pub fn block(&self) -> &PublicBlock;
    pub fn export(&self) -> Record;
    pub fn import(record: &Record) -> Result<Self, CorruptRecord>;
}

impl Session {
    /// Stage two of the replier: handshake and envelope 0 of step 0. If the save fails the keys are read
    /// again from the store. Fills of `rng`, in order: encapsulation, `R_0`, `rnd`.
    pub fn reply<S: SessionSuite>(suite: &S, keys: ReplierKeys, block: &VerifiedBlock, oob: OobSecret,
        first: &Plaintext, today: SlotDay, rng: &mut impl CryptoRng) -> Result<NewReply, ReplyError>;
    /// First message at the inviter. It takes the keys: an invitation serves for a single session.
    /// A refusal gives them back.
    pub fn accept<S: SessionSuite>(suite: &S, keys: InvitationKeys, auth: &AuthHash, oob: &OobSecret,
        message: &[u8], today: SlotDay) -> Result<NewAcceptance, NotAccepted<ReceiveError>>;

    /// Fills of `rng`, in order: if it opens a step, `R_s` and then the KEM; always, `rnd`.
    pub fn send<S: SessionSuite>(&mut self, suite: &S, plaintext: &Plaintext, rng: &mut impl CryptoRng)
        -> Result<Outgoing<'_>, SendError>;
    /// `message` is the content of an opened blob. A malformed envelope is `Diverged`.
    pub fn receive<S: SessionSuite>(&mut self, suite: &S, message: &[u8]) -> Result<Incoming<'_>, ReceiveError>;
    /// The last envelope once more. `None` if it was already deposited again today, for either reason,
    /// or no longer exists.
    pub fn deposit_again(&mut self) -> Option<Outgoing<'_>>;
    /// Expiry of skipped keys and closed steps. A day not later than the current one changes nothing.
    pub fn new_day<T: SessionStore>(&mut self, today: SlotDay, store: &mut T) -> Result<(), T::Error>;

    pub fn role(&self) -> Role;
    pub fn transcript_hash(&self) -> &TranscriptHash;
    pub fn today(&self) -> SlotDay;
    pub fn recovery_day(&self) -> SlotDay;
    /// The step is full: `send` would answer `AwaitingReply`, and `deposit_again` is due every day.
    pub fn awaiting_reply(&self) -> bool;
    /// The peer is at the cap and waits for a message from us: part of the saved state,
    /// true until our next step is open (SW-124).
    pub fn reply_due(&self) -> bool;
    /// The replier's reply, for SW-145. `None` once step 1 has been accepted.
    pub fn first_envelope(&self) -> Option<&Envelope>;
    pub fn import(record: &Record) -> Result<Self, CorruptRecord>;
}

impl NewReply {
    pub fn commit<T: SessionStore>(self, store: &mut T) -> Result<(Session, Envelope), T::Error>;
}
/// Dropped without `commit`, it loses only the keys in memory: the store still has the saved ones.
impl NewAcceptance {
    /// On success the keys of the invitation end here. If the save fails they come back.
    pub fn commit<T: SessionStore>(self, store: &mut T) -> Result<(Session, Plaintext), NotAccepted<T::Error>>;
}
/// `Debug` shows only the error.
pub struct NotAccepted<E> { pub keys: InvitationKeys, pub error: E }
/// It does not show the envelope. Only a committed send releases it.
impl Outgoing<'_> {
    pub fn commit<T: SessionStore>(self, store: &mut T) -> Result<Envelope, T::Error>;
}
impl Incoming<'_> {
    pub fn commit<T: SessionStore>(self, store: &mut T) -> Result<Plaintext, T::Error>;
}
```

- **Atomicity.** `SessionStore` is implemented in this crate over `ContactStore`, and `ContactStore`, still to be written, over `ClientStore`, with one `StoreTx` per `commit`. The latter closes the envelope in the two blobs with `BlobCipher` inside the transaction, so the session knows neither slots nor contacts. The envelope that `commit` returns is already saved: what leaves the device are the saved blobs.
- **ACK_DELETE.** The client queues it after a `commit` of `Incoming` or `NewAcceptance` and, equally, after a `Refused`, `NotReceived::Refused` included: then it saves the ACK_DELETE alone, because the session has not changed. If that save, a `commit` or a library (`Suite`) fails there is no ACK_DELETE (SW-061), and the envelope is tried again. `Refusal` reaches the interface, never the network (SW-124).
- **`deposit_again`** is called only with `awaiting_reply`, or after `Duplicate { deposit_again: true }`.
- **`KeyDerivation` is neither reused nor replaced.** The session has its own port, `SessionKeySchedule`, with typed secrets. That of `mix` extracts from a single `LayerSecret`, the handshake from four secrets. It stays where it is, and its move to `core` (§5) concerns slots, not the session. The session also defines its own `SuiteFailure`, so the client does not depend on `mix`.

### 6.5 I/O, in `sigylowire-runtime`

```rust
pub trait Clock: Send + Sync {
    /// Monotonic time: delays and deadlines.
    fn mono(&self) -> MonoTime;
    /// UTC time: epoch, slot day, expiry of published keys.
    fn unix(&self) -> UnixTime;
    fn sleep_until(&self, deadline: MonoTime) -> impl Future<Output = ()> + Send;
}

/// A client is not a node: the gateway knows it only as a connection (SW-092).
pub enum Peer { Node(NodeId), Client(LinkId) }

/// A client opens links only to its own gateways. Requests to a mailbox
/// go through the mixnet, from a gateway of another operator (SW-013).
/// `WireFrame` has a single size: a shorter message cannot be expressed.
pub trait FrameTransport: Send + Sync {
    type Error: core::error::Error + Send + Sync + 'static;
    fn send(&self, to: Peer, frame: WireFrame) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn recv(&self) -> impl Future<Output = Result<(LinkId, WireFrame), Self::Error>> + Send;
}
```

For randomness, `rand_core::CryptoRng` is used directly: a trait of our own would only add an adapter. In production the implementation is the system generator, in tests a ChaCha with a fixed seed.

## 7. Libraries

Versions read on 2026-12-29. The cryptographic reasons and the state of the checks are in RFC 0001, §13.

| Use | Choice | Rejected alternative |
|---|---|---|
| Hybrid KEM | `x-wing` 0.1.1, **never audited** | `libcrux-kem` 0.0.12: declares an earlier draft |
| Header | `chacha20` 0.10.2, `hmac` 0.13.0 | `chacha20poly1305`: its tag does not commit to the key, and the layered format requires that |
| Payload | `lioness-rs` 0.2.0, `blake2` 0.11.0 | |
| Derivation | `hkdf` 0.13.0, `sha2` 0.11.3 | `blake3`: the speed is not needed |
| Blob | `chacha20poly1305` 0.11.0 | `aes-gcm`: without hardware support constant time is harder |
| Signatures | `libcrux-ml-dsa` 0.0.13 with `ed25519-dalek` 3.0.0 | Ed25519 alone: it is not post-quantum |
| E2E session | our own, in `sigylomail-client` (RFC 0003), over `x25519-dalek` 3.0.0, `ml-kem` 0.3.7 (**never audited**), `chacha20`, `hmac`, `hkdf`, `sha2`: all already in `Cargo.lock` | `libsignal-protocol` v0.110.0: external use not supported, git dependency. `vodozemac` 0.12.0: X25519 only. `ml-kem` 0.3.8: requires Rust 1.89 |
| Tokens | `blind-rsa-signatures` 0.19.0 | `voprf`: the verifier must have the secret issuance key |
| Proof of work | `equix` 0.8.2, without the `compiler` feature | the default `compiler` feature: generates machine code at run time |
| Links | `rustls` 0.23.49 with `aws-lc-rs`, `tokio-rustls` 0.26.6 | `quinn`: more attack surface than necessary |
| Store | `redb` 5.0.1 | `rusqlite`: brings in SQLite, written in C |
| Secrets | `zeroize` 1.9.2, `subtle` 2.6.1 | |

The primitives appear only in `crypto`, behind the ports. `rustls` is in `runtime`, with the transport.

**What remains risky.**

- **The layer codec is ours.** It uses only existing primitives and closely follows the [Outfox](https://arxiv.org/abs/2412.19937) format, because we did not find a ready-made post-quantum crate. It must be reviewed by an external cryptographer before any real use.
- **The E2E ratchet is ours.** It follows Signal's public specifications and uses only library primitives, but the composition has no audit and no proof. It must be reviewed by an external cryptographer before any real use (RFC 0003, §13). The reasons for the choice are in RFC 0001, §9.1.
- **Tokens are classical.** A quantum adversary could forge them and send spam, not trace who obtained them.
- **At a distance, the replier is authenticated only by the safety code.** The invitation authenticates the inviter, against a quantum adversary too, if it arrives unaltered. Whoever intercepts a remote one can impersonate the replier, but nothing can be written to them until the user confirms the code. In person the reply card authenticates the replier, except against a quantum adversary who has photographed both codes. The composition is ours and awaits an external review (RFC 0001, §7.2 and §12).

**Effects on the configuration.** The workspace declares Rust 1.88, but `redb` 5.0.1 requires 1.90 and `equix` 0.8.2 requires 1.92: the minimum version will have to be raised. Today `deny.toml` refuses the LGPL-3.0 licence of `equix`: the exception will come in with the change that adds the library.

## 8. Tests

The test fails before the code exists. The `SW-nnn` requirements and their tests are in RFC 0001, §15 and, for the E2E session, in RFC 0003, §15. Fastest first:

1. **Vectors**, official for the primitives and frozen for our format.
2. **Hostile cases**: round trip, truncation, every bit flipped, replay, random order.
3. **Domains with deterministic doubles**, without cryptographic libraries. The real libraries are tested in the adapter.
4. **Negative compilation**: reusing a key or a SURB must not compile.
5. **Simulation** of clients, mixes and mailboxes in a single process, with injected time and randomness. One seed reproduces the whole execution.
6. **Fuzzing** of parsing, layer opening and reassembly.

The first four already exist for part of the code. The others are planned. Every attack found in review becomes a permanent test.

## 9. Order of work

| | Step | Status |
|---|---|---|
| 1 | `core`: frame, padding, epochs, anti-replay | done |
| 2 | `mix` and `crypto`: layers of a request | done |
| 3 | `mix`: SURB | done |
| 4 | `mix`: delays, cover; `testkit` | to do |
| 5 | `mailbox` with in-memory store, then `redb` in `runtime` | to do |
| 6 | `client`: E2E session of RFC 0003, with its ports in `crypto` | done, not audited |
| 7 | `client`: invitations, contacts, flows, encrypted store | begun: the invitation and the contact it opens, not audited |
| 8 | complete `runtime`, `node` and `cli` | to do |

After step 5 the simulation will be able to cover the DEPOSIT, FETCH, ACK_DELETE sequence.

## 10. Open questions

- Find an external cryptographer for the E2E session and for the layer codec, before any real use.
- When the save fails there is no ACK_DELETE (SW-061). Whether the client must then suspend all traffic is still to be brought into RFC 0001 or rejected (§6.4).
- No crate covers the token issuer and the five authorities that sign the epoch document. In tests `testkit` will simulate them. A public network needs two separate services, and who runs them has to be decided.
- The binary encoding of the epoch document requires an RFC of its own.
