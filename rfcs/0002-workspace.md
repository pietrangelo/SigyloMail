# RFC 0002: SigyloWire Cargo workspace

| | |
|---|---|
| Status | Draft. `sigylowire-core` is written and, for the route of a request, so are `sigylowire-mix` and `sigylowire-crypto`. The other crates are only designed |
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

`KeyDerivation` is in `mix` because today it is the only one that uses it. It will move to `core`, where `rosette.md` already places it, when `mailbox` also has to derive slots.

## 6. Planned traits

They are not code yet: the signatures may change when the first test is written. Simple types not defined here are omitted.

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
pub enum Emission { Deposit, Read, Loop }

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

/// The E2E session of RFC 0003. The state machine is domain logic, in this crate:
/// the ports below only offer primitives. Neither `Clone` nor serde.
pub struct Session { /* private */ }
impl Session {
    /// Step 0 for the replier. It takes only a block already verified against `auth_hash` (SW-110).
    /// With it comes `flow_seed`, for the roots of the flows.
    pub fn reply<S: SessionSuite>(suite: &S, block: &VerifiedBlock, oob: OobSecret, keys: ReplierKeys,
        today: SlotDay, rng: &mut dyn CryptoRng) -> Result<(Self, FlowSeed), SessionError>;
    /// Alice's session exists only as a candidate until the first message is saved (SW-125).
    pub fn accept<S: SessionSuite>(suite: &S, keys: &InvitationKeys, oob: OobSecret, first: &Envelope,
        today: SlotDay) -> Result<(Received<'static>, FlowSeed), Refusal>;
    /// `AwaitingReply` at the cap of the step (SW-119).
    pub fn send<S: SessionSuite>(&mut self, suite: &S, plaintext: &Plaintext, rng: &mut dyn CryptoRng)
        -> Result<Unsaved<'_>, SessionError>;
    pub fn receive<S: SessionSuite>(&mut self, suite: &S, envelope: &Envelope) -> Result<Received<'_>, Refusal>;
    /// Makes the skipped keys expire (SW-127).
    pub fn new_day<T: SessionStore>(&mut self, today: SlotDay, store: &mut T) -> Result<(), T::Error>;
}

/// New state and envelope, not saved yet. There is no way to read the envelope from here.
pub struct Unsaved<'s> { /* private */ }
impl Unsaved<'_> {
    /// Closes the envelope in the two blobs, saves everything, and only then returns them.
    /// Dropped without `commit`, it leaves the session as it was.
    pub fn commit<T: SessionStore>(self, cipher: &impl BlobCipher, places: [SlotSecrets; 2],
        rng: &mut dyn CryptoRng, store: &mut T) -> Result<[OutgoingBlob; 2], CommitError<T::Error>>;
}
/// The plaintext comes out only after the save, together with the pending ACK_DELETE (SW-122).
pub struct Received<'s> { /* private */ }
impl Received<'_> {
    pub fn commit<T: SessionStore>(self, ack: [SlotRef; 2], store: &mut T) -> Result<Plaintext, T::Error>;
}
/// Never visible on the network: the ACK_DELETE does not depend on it (SW-124).
pub enum Refusal { Duplicate, Diverged }

/// X25519. `agree` refuses a result of 32 zero bytes.
pub trait DiffieHellman {
    fn generate(&self, rng: &mut dyn CryptoRng) -> (DhSecret, DhPublic);
    fn agree(&self, ours: &DhSecret, theirs: &DhPublic) -> Result<DhShared, NonContributory>;
}
/// ML-KEM-1024. The private key is its 64-byte seed.
pub trait SessionKem {
    fn generate(&self, rng: &mut dyn CryptoRng) -> (KemSeed, KemPublic);
    /// The modulus check of FIPS 203. `CheckedKemPublic` comes only from here.
    fn check(&self, key: &KemPublic) -> Result<CheckedKemPublic, InvalidKemKey>;
    fn encapsulate(&self, key: &CheckedKemPublic, rng: &mut dyn CryptoRng) -> (KemCiphertext, KemShared);
    /// Never reports an altered ciphertext: only the tag of the envelope proves anything.
    fn decapsulate(&self, seed: &KemSeed, ciphertext: &KemCiphertext) -> KemShared;
}
/// One method per derivation of RFC 0003, §3 to §5: the labels are in a single place.
pub trait SessionKeySchedule {
    fn transcript(&self, parts: &HandshakeParts<'_>) -> TranscriptHash;
    fn handshake(&self, oob: OobSecret, shared: HandshakeSecrets, th: &TranscriptHash)
        -> Result<(RootKey, FlowSeed), SuiteFailure>;
    /// `kem` is absent in step 0 and in the odd steps.
    fn root(&self, root: &RootKey, dh: DhShared, kem: Option<KemShared>, context: &StepContext<'_>)
        -> Result<(RootKey, ChainKey), SuiteFailure>;
    fn chain(&self, chain: ChainKey) -> Result<(ChainKey, MessageKey), SuiteFailure>;
    fn fresh(&self, key: &MessageKey, rnd: &FreshRandom, plaintext: &Plaintext) -> Result<Fresh, SuiteFailure>;
    fn message(&self, key: MessageKey, fresh: &Fresh) -> Result<EnvelopeKeys, SuiteFailure>;
}
/// ChaCha20, then HMAC-SHA256. The keys are single-use and passed by value.
pub trait MessageCipher {
    fn seal(&self, keys: EnvelopeKeys, th: &TranscriptHash, header: &EnvelopeHeader, plaintext: &Plaintext)
        -> Result<Envelope, SuiteFailure>;
    /// Verifies the whole tag, in constant time, before decrypting.
    fn open(&self, keys: EnvelopeKeys, th: &TranscriptHash, envelope: &Envelope) -> Result<Plaintext, AuthenticationFailed>;
}
pub trait SessionSuite: DiffieHellman + SessionKem + SessionKeySchedule + MessageCipher {}

/// Every call is a single transaction, durable when it returns: all or nothing.
pub trait SessionStore {
    type Error: core::error::Error;
    fn load(&self, contact: ContactId) -> Result<Option<SessionRecord>, Self::Error>;
    /// State, both blobs and slot index (SW-118).
    fn save_sent(&mut self, state: &SessionRecord, outbox: &[OutgoingBlob; 2]) -> Result<(), Self::Error>;
    /// State, plaintext and pending ACK_DELETE. For the first message, also the roots of the flows
    /// and the deletion of the invitation keys (SW-138).
    fn save_received(&mut self, state: &SessionRecord, message: &Plaintext, ack: [SlotRef; 2])
        -> Result<(), Self::Error>;
    fn save_day(&mut self, state: &SessionRecord) -> Result<(), Self::Error>;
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

- **Session.** `sigylomail-client` owns the state machine of [RFC 0003](0003-e2e-session.md), `sigylowire-crypto` implements the four ports of `SessionSuite`. `KeyDerivation` of `mix` is not reused as it is: its extraction takes a single 32-byte secret, the handshake has several.
- **Saving.** Session state, slot index and outgoing blobs are saved in the same transaction, before sending (SW-052). The types enforce it: `send` does not return the envelope, `commit` returns the blobs after the save. `SessionStore` is realised in this crate on top of `ClientStore`, with one `StoreTx` per call.
- **ACK_DELETE.** It is sent only after an opened blob, on real and dummy flows (SW-061). After an empty read it could delete a blob that arrived in the meantime. If the save fails, the client suspends all traffic, as if it were offline: a missing ACK_DELETE would reveal which flows are real. This suspension is a proposal: RFC 0001 does not provide for it yet, and the gateway sees it.
- **Dummy flows.** Their resemblance to real ones is approximate. A mailbox that observes for a long time can draw a statistical clue from it: this is limit L3 of RFC 0001.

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
- **The replier is authenticated only by the safety code.** The invitation authenticates the inviter, against a quantum adversary too, if it arrives unaltered. Whoever intercepts it can impersonate the replier until the code is compared. The composition is ours and awaits an external review (RFC 0001, §7.2 and §12).

**Effects on the configuration.** The workspace declares Rust 1.88, but `redb` 5.0.1 requires 1.90 and `equix` 0.8.2 requires 1.92: the minimum version will have to be raised. Today `deny.toml` refuses the LGPL-3.0 licence of `equix`: the exception will come in with the change that adds the library.

## 8. Tests

The test fails before the code exists. The `SW-nnn` requirements and their tests are in RFC 0001, §15 and, for the E2E session, in RFC 0003, §15. Fastest first:

1. **Vectors**, official for the primitives and frozen for our format.
2. **Hostile cases**: round trip, truncation, every bit flipped, replay, random order.
3. **Domains with deterministic doubles**, without cryptographic libraries. The real libraries are tested in the adapter.
4. **Negative compilation**: reusing a key or a SURB must not compile.
5. **Simulation** of clients, mixes and mailboxes in a single process, with injected time and randomness. One seed reproduces the whole execution.
6. **Fuzzing** of parsing, layer opening and reassembly.

The first three already exist for part of the code. The others are planned. Every attack found in review becomes a permanent test.

## 9. Order of work

| | Step | Status |
|---|---|---|
| 1 | `core`: frame, padding, epochs, anti-replay | done |
| 2 | `mix` and `crypto`: layers of a request | done |
| 3 | `mix`: SURB, delays, cover; `testkit` | to do |
| 4 | `mailbox` with in-memory store, then `redb` in `runtime` | to do |
| 5 | `client` with the E2E session of RFC 0003 and encrypted store; its ports in `crypto` | to do |
| 6 | complete `runtime`, `node` and `cli` | to do |

After step 4 the simulation will be able to cover the DEPOSIT, FETCH, ACK_DELETE sequence.

## 10. Open questions

- Find an external cryptographer for the E2E session and for the layer codec, before any real use.
- Bring into RFC 0001, or reject, the suspension of traffic when the save fails (§6.4).
- No crate covers the token issuer and the five authorities that sign the epoch document. In tests `testkit` will simulate them. A public network needs two separate services, and who runs them has to be decided.
- The binary encoding of the epoch document requires an RFC of its own.
