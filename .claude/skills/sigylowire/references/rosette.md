# Rosette

The shape of the code, taken from [Sigylo](https://github.com/pietrangelo/Sigylo). Every context is a petal: a pure domain with two rings. The outside world lives in the adapters, and the shells do no more than connect.

```text
shell ──► adapters ──► application ──► core
  └─────────────────────────▲
```

Dependencies go only towards the centre.

## Rings of a domain

| Ring | Contains | Does not contain |
|---|---|---|
| `src/core/` | immutable values, format, deterministic rules | ports, use cases, any `use crate::application` |
| `src/application/` | use cases, ports (`ports.rs`), test doubles (`fakes.rs`) | concrete libraries |
| `src/lib.rs` | `#![forbid(unsafe_code)]`, the two modules, the re-exports | logic |

`core` here is a ring, not to be confused with the crate `sigylowire-core`.

Neither ring admits `std::{fs, net, io, process, env, thread, time, os, path, backtrace}`, `std::sync::{mpsc, Condvar}` or two families of macros: those that print to the console, such as `println!` and `dbg!`, and those that read files or the environment at compile time, such as `include_str!` and `env!`. Time and randomness arrive as arguments or from a port.

For a duration use `::core::time::Duration`. The leading `::` is needed: without it, `core` can mean the ring.

## Crate roles

Every crate declares its role in the manifest:

```toml
[package.metadata.rosette]
role = "domain" # or "adapters", "shell", "tool"
```

| Role | May depend on | Crates |
|---|---|---|
| `domain` | other domains, `zeroize`, plus the pure `thiserror`, `subtle`, `rand_core` | `sigylowire-core`, `sigylowire-mix`, `sigylowire-mailbox`, `sigylomail-client` |
| `adapters` | only domains and external libraries; the limit does not apply to `dev-dependencies` | `sigylowire-crypto`, `sigylowire-runtime` |
| `shell` | everything, but it does no more than connect | `sigylowire-node`, `sigylomail-cli` |
| `tool` | what it needs | `sigylowire-testkit`, `architecture-guard` |

In Sigylo the domain admits only `zeroize`. The other three libraries are an extension of this project: they do no I/O and contain no primitives. Of `rand_core` only the traits are used, without the features that bring in the system generator.

`#![forbid(unsafe_code)]` applies in every crate. In the domains it has no exceptions; in another crate an exception must be isolated and justified in the design.

`tools/architecture-guard` also checks details that are not written here: if it fails, the message says which rule is violated. If it passes, it does not prove everything.

## Ports

- The port lives in the domain that needs it and speaks with its types. It does not name the library.
- The adapter implements it. The exception is `FrameOpener`, which `mix` realises using its own cryptographic ports. The shell chooses which adapter to use.
- The comment of the port says what its implementer must guarantee, for example "never returns unauthenticated text".
- A domain is tested with deterministic doubles, without cryptographic libraries. The real libraries are tested in the adapter's tests.

The state machine of the E2E session is domain logic: it lives in `sigylomail-client`, not in the adapter ([RFC 0002, §6.4](../../../../rfcs/0002-workspace.md#64-client-in-sigylomail-client)).

`sigylowire-crypto` implements the cryptographic ports and defines none:

| Domain | Cryptographic ports |
|---|---|
| `sigylowire-core` | key derivation (`KeyDerivation`) |
| `sigylowire-mix` | KEM, encryption of header and payload, signatures |
| `sigylowire-mailbox` | verification of tokens and proof of work |
| `sigylomail-client` | token collection, computation of the proof of work, blob encryption, the digests and derivations of the invitation (`InvitationSchedule`) and, for the E2E session, X25519, ML-KEM-1024, key schedule, message cipher |

The ports for saving in `sigylomail-client` are transactions, one for each owner of a state: `InvitationStore` for an invitation, `ContactStore` for a contact, `SessionStore` for a session. The contact implements the last one over its own, so what a session saves enters the record of its contact.

## Status

`tools/architecture-guard` checks roles, dependencies, rings and purity of the domains in CI. It repeats the table of roles in `CRATES` (`src/manifest.rs`): a new crate is added here and there, otherwise the check fails. Locally: `cargo run --locked -p architecture-guard`. What it does not see is written at the top of its `src/lib.rs`.

One exception remains: `tests/ingress.rs` of `sigylowire-core` uses a real AEAD, through a test-only adapter in `tests/support` and dev-dependencies. It is not the production suite: that one is in `sigylowire-crypto`, and its tests are in the `tests/` of that crate.
