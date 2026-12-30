# SigyloMail

**SigyloWire** is an asynchronous messaging protocol, similar to email, written in Rust. It aims to protect not only what people write, but also who writes to whom, from where and when. Messages cross a *mixnet*, three nodes that delay and shuffle fixed-size frames, and wait in *blind mailboxes*, which store encrypted blobs without knowing sender or recipient. **SigyloMail** is the client for that protocol. There is no client application yet.

> [!WARNING]
> **Experimental. Do not use it to protect real communications.**
> - There is no working messenger here: only part of the protocol is written.
> - Nothing has had an independent audit.
> - The code that wraps frames in layers is our own composition of existing primitives. It follows the published Outfox design with differences, and nobody has verified that the Outfox proof still holds.
> - The end-to-end handshake and ratchet are our own composition too, shaped on Signal's public specifications. No published proof covers them.
> - Both compositions need an external cryptographic review before any use other than testing.

## How a message travels

This is the design in [RFC 0001](rfcs/0001-sigylowire-v0.1.md), not a running system. See [Status](#status) for what exists.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/message-flow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/message-flow-light.svg">
  <img src="docs/message-flow-light.svg" width="960" alt="Diagram of the specified design, in three rows. Row 1: the sender's client sends a DEPOSIT request through its gateway and through mixes L1, L2 and L3 to a mailbox. Row 2: the recipient's client sends a FETCH request through its own gateway and through mixes L1, L2 and L3 to the same mailbox. Row 3: the response returns from the mailbox through mixes L1, L2 and L3 and the recipient's gateway to the recipient's client, along the return path called SURB. The mailbox never pushes. A table below the rows says what each role sees and does not see; the README repeats it as text.">
</picture>

1. **Encrypt.** The sender's client encrypts the message end to end and pads it into a blob of fixed size. The blob is meant for a *slot*, a single-use place in a mailbox that only the two contacts can compute. A long message is split over several blobs.
2. **Deposit.** The client wraps a DEPOSIT request in four layers of encryption, one for each mix and one for the mailbox, and hands the frame to its gateway. Sending times do not depend on whether there is mail: when there is none, the client deposits a dummy.
3. **Mix.** The gateway forwards the frame without opening it. Each mix removes one layer, holds the frame for the time the sender chose and passes it on. The mailbox opens the last layer and stores the blob.
4. **Fetch.** The mailbox never pushes. The recipient's client keeps asking, one slot per FETCH request, on real and dummy conversations alike.
5. **Return.** Every request carries a *SURB*, a single-use return path. After a short random wait, the mailbox uses it to send its response back through three mixes and the recipient's gateway, without learning whose client it reaches. Here the gateway opens the last header layer, which only tells it which connection to deliver to: the content stays encrypted. The SURB is not the recipient's written answer: that is a new message, with a DEPOSIT of its own.

Among other things, the diagram leaves out that every message is deposited in two mailboxes, that the sender too receives a response to each DEPOSIT, and that mixes are chosen again for every frame. A single kind of node, the *edge*, acts as both gateway and mailbox. A request must enter and return through an edge of a different operator from the mailbox's.

| Role, acting alone | Sees | Does not see |
|---|---|---|
| Client | Its own contacts, routes and messages | What the nodes do with its frames |
| Gateway | The client's IP address, when it is online, the neighbouring mix of each frame | The command, the slot, the contacts |
| Mix | The previous and the next node, how long to hold the frame, its epoch (the hour it belongs to) | The client's IP address, the command, the slot, the content |
| Mailbox | The command, the slot, the encrypted blob, arrival times, repeated reads of a slot | Clients' IP addresses, identities, the content of the blob |

Around a change of epoch even a single mix learns a little more, and roles that collude, or watch for a long time, learn much more: see [Limits of the anonymity](#limits-of-the-anonymity). The price of the design is time and bandwidth. [RFC 0001](rfcs/0001-sigylowire-v0.1.md#10-cover-traffic) estimates that a short message typically arrives in 30 to 60 minutes with both clients online, and that each client moves almost 100 MB per day.

## Status

"Written" means that the code and its tests are on the `main` branch. It does not mean audited.

| Part | Status |
|---|---|
| Fixed-size frame, padding, epoch window | Written, in [`sigylowire-core`](crates/sigylowire-core) |
| Order of checks at a node's entrance and replay filter | Written, in `sigylowire-core`, except the per-link rate limit. The filter is in memory only |
| Layers of a request: building them and opening them at each node | Written, in [`sigylowire-mix`](crates/sigylowire-mix) |
| Responses through a SURB | Written, in `sigylowire-mix` and `sigylowire-core`: building the SURB and the response, opening each layer on the way back, and the client's table of pending replies. No mailbox or gateway runs them yet, and two duties of the mailbox are not written: checking the first mix of the SURB and the random wait |
| Post-quantum hybrid cryptography for the layers and for the end-to-end session | Written on existing libraries, in [`sigylowire-crypto`](crates/sigylowire-crypto) |
| DEPOSIT, FETCH, ACK_DELETE and EPOCH_SYNC | Specified only. The code reads and writes the common format of requests and responses, but there is no mailbox to carry the commands out |
| End-to-end handshake and ratchet | Written, in [`sigylomail-client`](crates/sigylomail-client), following [RFC 0003](rfcs/0003-e2e-session.md), except what it leaves to the client, such as the notices to the user. Nothing uses them yet: the invitations and the encrypted store they need do not exist |
| Invitations, slot derivation and renewal, encryption of the blobs, splitting of long messages | Specified only |
| Delays, cover traffic, choice of the route | Specified only. A frame carries its delays, but nothing waits for them yet |
| Epoch documents | Specified only, and their binary encoding is still open |
| Anti-spam tokens, proof of work | Specified only |
| Networking, node program, client application | Designed only, in [RFC 0002](rfcs/0002-workspace.md) |
| Simulator to measure the anonymity | Required by the specification, not on `main`. In progress in pull request [#19](https://github.com/pietrangelo/SigyloMail/pull/19) |

Each crate has an `AUDIT.md` with its internal checklist and its open limits.

## Limits of the anonymity

These are the main limits. The full list is in the specification, in [§3](rfcs/0001-sigylowire-v0.1.md#3-threat-model), [§12](rfcs/0001-sigylowire-v0.1.md#12-post-quantum-status) and [§16](rfcs/0001-sigylowire-v0.1.md#16-accepted-limits-and-open-questions). Those of the end-to-end session are in [RFC 0003](rfcs/0003-e2e-session.md#12-known-limits). RFC 0001 reports a few simulations of single attacks, but the measurements it requires before declaring any level of anonymity are not complete.

- **Global observer.** Against someone who watches every link, there is no numerical guarantee in the long term.
- **Few users.** You can hide only among the people who are online. The client must warn when the network's estimate is below 100 online clients, and must not call the network anonymous then.
- **Malicious mixes.** Protection against tracing needs at least one honest mix on the route, with enough traffic. If one mix in ten is malicious in every layer, about one frame in 1000 crosses only malicious mixes *(estimate)*, and a client sends thousands of frames per day. Even with an honest mix in between, a colluding first and last node can confirm the route of a request by destroying the frame. An attacker who blocks the other frames at that mix (*n−1 attack*) can be noticed only through the losses, not prevented.
- **A mailbox and one of your gateways that collude.** Even if every mix is honest, they can find which connection reads a slot by discarding or holding replies: the client may notice the losses or the delays, but nothing stops the attack. Just by comparing times they can narrow down the candidates, and then the client has nothing to notice. v0.1 has no countermeasure.
- **Change of epoch.** For some minutes around every hourly change of keys, a mix can tell some responses from requests. v0.1 has no countermeasure for this either.
- **Time.** Whoever observes for long who is online and which slots fill up can narrow down the candidates (*intersection attacks*). A single mailbox can link repeated reads of the same empty slot within a day, and colluding mailboxes can guess that some slots belong together. Dummy conversations do not have exactly the same history as real ones. Whoever is often offline has less protection.
- **Use is visible.** Your internet provider and your gateways know that you use SigyloWire, from which IP address and when you are online.
- **Dishonest authorities.** Five authorities sign the state of the network. Three dishonest ones can split it, four can replace it.
- **Not everything is post-quantum.** An attacker with a quantum computer could forge the anti-spam tokens. If they also photographed both codes of an invitation made in person, they could impersonate the person who replies.
- **Invitations.** With a remote invitation, whoever obtains its secret can impersonate the person who replies, even without a quantum computer. The client sends them no user content until the user confirms that the two contacts compared the safety code, but it cannot know whether they really did. Whoever can replace an invitation in transit can impersonate the inviter too. Only that comparison can reveal it, and for invitations made in person it is optional.
- **Devices and contacts.** A permanently compromised device and a contact who reveals what they receive are out of scope. Whoever copies a device's keys even once can recognise its slots for days, and recovery needs both contacts to write.

## Repository layout

| Path | Contents |
|---|---|
| [`rfcs/`](rfcs) | [RFC 0001](rfcs/0001-sigylowire-v0.1.md), the protocol, [RFC 0002](rfcs/0002-workspace.md), the Rust workspace, and [RFC 0003](rfcs/0003-e2e-session.md), the end-to-end session |
| [`crates/`](crates) | The crates written so far |
| [`models/`](models) | [Quint](https://quint-lang.org) models of some of the flows that depend on the order of events. They look for holes in the logic and prove nothing about cryptography or anonymity |
| [`tools/`](tools) | Checks that CI runs on the repository, among them `architecture-guard` for the architecture rules |
| [`docs/`](docs) | The diagram above |

## Build and test

You need stable Rust; the workspace declares 1.88 as its minimum. The CI uses the latest stable toolchain and runs these commands, among other checks such as `cargo-deny` on the dependencies:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo run --locked -p architecture-guard
cargo test --workspace --locked
```

## Contributing, security, licence

- Start from the [RFCs](rfcs): they are the source for design, code and tests. Write the failing test first, then the code, then attack the result as an adversary would. Do not write cryptographic primitives: they come from mature libraries. Everything in the repository is in English.
- Report vulnerabilities in private, as [SECURITY.md](SECURITY.md) explains. Do not open a public issue.
- The licence is the [GNU Affero General Public License, version 3](LICENSE).
