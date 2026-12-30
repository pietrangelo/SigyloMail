---
name: sigylowire
description: Write or change Rust code of SigyloWire and SigyloMail. Use it when the work touches a `sigylowire-*` or `sigylomail-*` crate, the frame, slots, epochs, anti-replay, ratchet, mixnet, FETCH/DEPOSIT/ACK_DELETE/EPOCH_SYNC, keys, post-quantum cryptography or network errors.
---

# Writing SigyloWire

- **Before writing:** look for the concept in the [glossary](references/domain.md) and then in the code (`rg 'pub (struct|enum|trait|fn)' crates/`). If it exists, extend its owner.
- **Where to put it:** choose crate and ring with the [Rosette](references/rosette.md).
- **Inner cycle:** follow [`sigylowire-slice`](../sigylowire-slice/SKILL.md).
- **Before delivering:** compare the diff with the [traps](references/traps.md).

> **Status:** pre-alpha, no audit. The source is [RFC 0001](../../../rfcs/0001-sigylowire-v0.1.md): the `SW-nnn` requirements cited here are there, with their test. Those of the E2E session are in [RFC 0003](../../../rfcs/0003-e2e-session.md).

## Write it this way

| Write | Do not write | Why |
|---|---|---|
| `struct Epoch(u32)`, `struct SlotDay(u32)`, `struct SlotId([u8; N])` | bare `u32`, `[u8; 32]` in signatures | two different values are not swapped by mistake |
| `Frame::parse(&[u8]) -> Result<Frame, _>`, then only `Frame` | validations repeated further on | what has been read is already valid |
| `fn accept(&mut self, now: Epoch, ..)` | `SystemTime::now()` in the domain | deterministic time in tests |
| `rng: &mut impl CryptoRng` as an argument | `rand::rng()` inside a function | isolated and replaceable RNG |
| constants in the `layout` module | sizes scattered in the code | the specification changes in a single place |
| `WriteCap` and `DeleteCap` | a single `SlotKey` | one right is not used in place of the other |
| `enum Action { Forward { .. }, Deliver { .. } }` | `Option` and boolean flags | impossible states cannot be represented |
| port in the domain (`trait FrameOpener`) | cryptographic library used by the domain | the domain is tested without real cryptography |
| `subtle::ConstantTimeEq` on tags and secrets | `==` | the comparison time reveals no bytes |
| `Zeroizing<[u8; N]>` or `ZeroizeOnDrop`, manual redacted `Debug` | `#[derive(Clone, Debug, PartialEq)]` on a key | no copies, no logs |
| `?` with `thiserror` errors | `.unwrap()`, `.expect()`, `xs[i]` on received data | a hostile frame does not stop the node |
| detailed error inside, a single outcome on the network | an error code per cause | the errors are not an oracle |
| `let Some(x) = y else { return .. }` | nested two-branch `match` | the normal case stays on the left |

## Ingress order in a node

```text
parse → epoch window → authentication → replay → (Deliver only) body → unpadding → command
```

The order is a security property: recording a tag before authenticating lets the filter be poisoned, checking the padding first creates an oracle. [`examples/ingress.rs`](examples/ingress.rs) shows it in compiled and tested code.

## Boundaries

- The domains follow the [Rosette](references/rosette.md). `sigylowire-crypto` too is synchronous and without I/O: async, clock and network live only in `sigylowire-runtime`.
- The deterministic RNG lives in `sigylowire-testkit`, only as a dev-dependency and never behind a feature.
- The profiles use `panic = "unwind"`: with `abort` the `Drop`s do not wipe the keys.

## Post-quantum

- A shared secret comes from a hybrid exchange, classical and PQ together, with the combiner given by the specification. Never two secrets concatenated by hand.
- If the PQ part is missing or fails, the operation fails. There is no classical-only fallback.
- Handshake, ratchet, routing layers, signatures and credentials are assessed one by one: covering one does not cover the others.
- PQ keys and ciphertexts take hundreds or thousands of bytes: every suite change goes through `layout`.

## Use what exists

| You need | Use | Do not write |
|---|---|---|
| Post-quantum handshake and ratchet | the session of [RFC 0003](../../../rfcs/0003-e2e-session.md) in `sigylomail-client`, over library primitives | a second ratchet, or a variant of it |
| Hybrid KEM per layer | X-Wing from an existing crate | a combination of secrets |
| Layered packets | the codec of the specification, written only once because no mature PQ crate exists | local variants of the format |
| Comparisons and wiping | `subtle`, `zeroize` | XOR loops, `fill(0)` |
| Random source | `rand_core::CryptoRng` trait | a trait of our own |

Versions: [RFC 0002, §7](../../../rfcs/0002-workspace.md#7-libraries). Audits and parts we write ourselves: [RFC 0001, §13](../../../rfcs/0001-sigylowire-v0.1.md#13-mature-libraries-and-our-own-parts). Before adding a library check version, maintenance and audits today, not from memory.

## Where to read next

| You need | Read |
|---|---|
| Format, commands, `SW-nnn` requirements and their tests | [RFC 0001](../../../rfcs/0001-sigylowire-v0.1.md) |
| E2E handshake and ratchet | [RFC 0003](../../../rfcs/0003-e2e-session.md) |
| Terms, invariants, owning crate | [`references/domain.md`](references/domain.md) |
| Rings, crate roles, ports | [`references/rosette.md`](references/rosette.md) |
| Why an obvious form is dangerous, and the test that blocks it | [`references/traps.md`](references/traps.md) |
| Flows already modelled, with crashes, retries and clocks | [Quint models](../../../models/README.md) |
| Shape of a domain module with its tests | [`examples/ingress.rs`](examples/ingress.rs) |
