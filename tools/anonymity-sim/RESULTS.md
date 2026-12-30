# Anonymity simulator: first results (SW-002, partial)

## Update 2026-12-30 (2): mailboxes cannot group a flow's slots; the realistic leak is small

**Can colluding mailboxes group the slots of one flow-day?** New linkage `chain` (`--linkage chain`): the coalition of all mailboxes links a slot to the one whose first OK came just before its first read, with window and lookahead tuned on a separate simulated world. Measured in Rust and in the independent NumPy implementation: precision about 1e-4 at 50 clients (0 correct links of 12,104 in one Rust day), every chain mixes flows. The reader returns to a flow about 21 minutes after an opening, and meanwhile the mailboxes see about a thousand other first reads. Chain units give an advantage of 0.01 ± 0.03, below plain slots. So the flow-day results above are a pessimistic oracle, not a reachable attack by this route.

**Realistic case: slot linkage.** NumPy reference, 24 worlds per row, 50 clients, 30 days, all edges, advantage after 30 days (Δ = difference from current, Welch 95%):

| Profile | Always online | Δ | Half offline | Δ | Median latency online / offline |
|---|---|---|---|---|---|
| current (480 / 2160, 32 flows, 60 s) | 0.066 ± 0.021 | | 0.111 ± 0.016 | | 33 min / 8.0 h |
| half (240 / 1080, 16, 150 s) | 0.060 | -0.007 ± 0.027 | 0.159 | **+0.047 ± 0.020** | 49 min / 9.0 h |
| third (160 / 720, 16, 180 s) | 0.044 | -0.022 ± 0.029 | 0.179 | **+0.067 ± 0.021** | 70 min / 10.8 h |
| combo (480 / 960, 16, 150 s) | 0.048 | -0.018 ± 0.026 | 0.199 | **+0.087 ± 0.023** | 62 min / 12.2 h |

Rust, 6 worlds, current, slot: 0.063 [0.03, 0.09]; nulls within ±0.02.

Conclusion for the owner's question: against a **passive** adversary, in the realistic case, today's profile leaks little (advantage about 0.07, 0.11 for users online half of the time, 50 users, 30 days). Lighter profiles keep that level only for users who are always online; for users often offline they leak significantly more. No light profile can be proposed for everyone on this evidence. These figures do not cover **active** attacks: the red-team measured the L11 drop marking separately (review of PR 22, finding Q22-B3) and found it much stronger, median rank 2-10 of 500 connections with 4 linked replicas, without any mail, visible to SW-085 but not stopped. The protection is therefore limited by L11, not by the profile. A profile choice would split users into recognisable groups (§10), which is not measured here.

## Update 2026-12-30: making dummy flows look like real ones made things worse

Tried on the owner's choice ("fix the dummy traffic first"). Rule tested (`--cover-shape uniform`, profiles `*-u`): at each deposit tick the client picks one of the flows it writes uniformly at random and sends that flow's next replica, or a filler message if it has none. Real and dummy flow-days then carry the same number of deposits (about 15). Measured, and confirmed by the independent NumPy implementation (12 worlds each):

| 50 clients, 30 days, all edges, flow day | legacy (today) | uniform |
|---|---|---|
| Best attack, always online | 0.26-0.29 | **0.56-0.57** |
| Best attack, online half of the time | 0.26 | 0.62 |
| Slot linkage only | 0.07 | 0.06 |
| Median latency, always online | 33 min | 6.7 h |

Cause: every deposit carries the same small timing evidence about its writer (unchanged, about 0.22 nats). Under `uniform` a real flow receives about 15 deposits a day instead of 4, so a linked flow-day carries about five times more evidence about who wrote it. Hiding the count costs more than the count revealed.

What follows:
- The protection depends above all on whether an adversary can **group the slots of one flow-day**. With slot linkage only, every profile stays near chance; with flow-day grouping, today's profile reaches about 0.26 after 30 days. The flow-day oracle is pessimistic: what mailboxes can really link (for example by chaining a reader's reads, L3) has not been measured yet, and is the next thing to measure.
- Fewer deposits per real flow-day is better, not worse. Dummy traffic should not be poured into real flows.
- A third statistic ("slog") was added: it reaches about 0.29 on today's profile with 24 worlds (0.37 with 6 worlds was noise; no ground truth used, checked by an independent review).
- `uniform` stays in the tool as a documented negative result. RFC 0001 is unchanged.


Date: 2026-12-29. Tool: `tools/anonymity-sim`, model in this file's section "Model". These are **attacker-side bounds**: a number is what one passive attack achieved. An attack that fails does not prove the protocol safe, and a stronger attack exists for at least one case below.

## Question

Can SigyloWire be made lighter (less traffic, shorter waits) while protecting as well as today? RFC 0001 Q3 says 32 flows and 60 s per hop were reasoned, not measured.

## Answer in short

1. The current profile leaks: an observer of all edges that can group one flow's slots of one day reaches an advantage (§3.1) of about **0.26 after 30 days with 50 users** and about **0.13 with 500 users**. A mailbox that can only link one slot gets about 0.05.
2. Without cover traffic, or with Tor-like timing, the contacts of a user are found within days (advantage 0.99 to 1.00 after 7 days, 500 users).
3. Profiles with half or a third of the traffic and longer delays leak no more than today **when users are always online**, confirmed by an independent implementation. **When users are online half of the time they leak more** (about 0.42 to 0.46 against 0.27).
4. A profile with all the deposits, half the reads, 16 flows and 150 s per hop (55% of the traffic) leaks less than today on our two statistics in both cases, but an independent, stronger attack ("Slog", below) reaches **0.44 against 0.21** for today when users are often offline.
5. The cause found in both 3 and 4: **dummy flows do not look like real ones**. A dummy flow-day carries a different number of deposits than a real one, and with users who go offline the deposits of real flows bunch up after reconnection. Fixing how dummy deposits are spread is the lever, before changing any parameter.

**Proposal: do not change the RFC 0001 parameters yet.** Next slice: make the deposits of dummy flows follow the distribution of real flows (including after an offline period), add the Slog attack to the tool, and measure the light profiles again.

## Results

50 clients, 5 contacts each, 2 messages per day per real flow, 30 days, adversary = all edges (A4) or global links plus all mailboxes (A7), honest mixes, flow-day linkage unless said otherwise. Advantage after 30 days, mean and 95% Student interval over independent worlds (12 or 24). "Offline": online half of the time, periods of 8 h on average.

| Profile | Deposits / reads per day, flows, mean hop | MB per day up + down | Median latency, always online | Advantage, always online | Advantage, half offline |
|---|---|---:|---:|---|---|
| current | 480 / 2160, 32, 60 s | 43.3 + 54.1 | 33 min | 0.26 [0.22, 0.30] | 0.27 [0.22, 0.31] |
| half | 240 / 1080, 16, 150 s | 21.6 + 27.0 | 49 min | 0.20 [0.15, 0.25] | 0.42 [0.38, 0.46] |
| third | 160 / 720, 16, 180 s | 14.4 + 18.0 | 70 min | 0.18 [0.14, 0.23] | 0.46 [0.42, 0.50] |
| combo | 480 / 960, 16, 150 s | 23.6 + 29.5 | 63 min | 0.15 [0.08, 0.21] (current in the same seeds 0.29) | 0.13 [0.06, 0.20] (current 0.27); **Slog 0.44** (current 0.21) |
| mixnet without cover | only real traffic, 60 s | 5.9 + 7.3 | 26 min | 1.00 after 30 days; 0.99 after 7 | not measured |
| Tor-like (no cover, 0.1 s per hop) | only real traffic | 5.9 + 7.3 | 19 min | 1.00 after 7 days; 0.92 after 1 | not measured |

Median latency when users are online half of the time: about 8 h for current, 9 to 13 h for the others, dominated by the offline periods.

Other cases (always online, 30 days):

| Case | current | half | third |
|---|---|---|---|
| 500 clients, all edges | 0.13 [0.04, 0.23] | 0.07 [-0.06, 0.21] | 0.12 [0.09, 0.16] |
| Slot linkage only (what a mailbox can do), all edges | 0.05 [-0.03, 0.13] | 0.11 [0.05, 0.16] | 0.03 [-0.01, 0.07] |
| One mailbox and one gateway (L12) | 0.00 [-0.07, 0.07] | 0.04 [-0.03, 0.11] | 0.05 [-0.02, 0.11] |
| 6 messages per day per flow | 0.30 [0.25, 0.34] | 0.27 [0.22, 0.32] | 0.27 [0.22, 0.32] |

Combo with 500 clients, always online: 0.13 [0.03, 0.24].

Independent check (NumPy implementation written from the model only by a different agent, 12 worlds per profile; not in the repository yet, it comes with the Slog attack in the next slice): always online, half and third leak no more than current under four statistics; third and combo clearly less. Half the time offline, Slog reaches 0.44 ± 0.03 on combo against 0.21 ± 0.03 on current.

## Model

A statistical model of clients, mix delays and mailboxes; it does not run the protocol code. Values of RFC 0001 with PR 12: reads one every 40 s, no separate loops, three hops with exponential delays redrawn above 9 means, mailbox hold exponential 30 s redrawn above 120 s, ACK_DELETE 1 to 24 h after a hit, reads in random rotation with 3/4 on the expected counter, two replicas in two random mailboxes, two gateways.

The adversary sees send times of every client, and of the responses where it holds the gateway, plus every event of the mailboxes it holds. It never sees flows, contacts or which flows are dummy. For each event it computes how likely each client is to have caused it, from the delay law. Per unit (slot, or flow-day as an oracle that is pessimistic for us) it multiplies those ratios; it then sums over days the evidence that A writes to X, with two statistics (log score and likelihood ratio) whose shapes are learned on a separate simulated world. The game is that of RFC 0001 §3.1: tell a real contact from a stranger.

## Validation

`anonymity-sim validate` checks 27 known answers and passes all: occupancy and entropy of one exponential mix, route delay, Danezis' statistical disclosure (453 rounds), Oya et al.'s factor for dummies, per-event separation, null game, no-mixing case, the red-team's L12 runs, determinism, and the independent NumPy program.

## Not covered (SW-002 is not yet satisfied)

- The read rules proposed in PR 22 (which day a visit reads in SW-083, the closing reads of SW-089, ACK_DELETE after about 2.5 days in SW-061, limit L16 on flows above 32): the model follows RFC 0001 as merged with PR 12. Results must be re-run if PR 22 is merged.
- 5000 clients: only timed (about 5 minutes per world for 7 days), not measured.
- Active attacks (L11 drops and holds; measured outside this tool by the red-team, Q22-B3), the epoch marking of L13, malicious mixes, loss.
- A3 alone (one curious mailbox) as a separate row.
- The Slog attack is in the NumPy program, not yet in the Rust tool.
- Users with different online habits in one population, gateway choice tied to mailbox operator (SW-013), real social graphs.
- Two profiles in one network (`--split` exists; its result is not reported here).

## Reproduce

```
cargo build --release -p anonymity-sim
anonymity-sim validate --seed 1
anonymity-sim run --scenario current --users 50 --days 30 --worlds 24 --level edges --linkage flow-day --seed 2
anonymity-sim run --scenario current --users 50 --days 30 --worlds 24 --level edges --linkage flow-day --seed 4 --online-fraction 0.5 --mean-online 28800
anonymity-sim run --scenario current --deposits 240 --reads 1080 --flows 16 --hop-delay 150 --users 50 --days 30 --worlds 24 --level edges --linkage flow-day --seed 4 --online-fraction 0.5 --mean-online 28800
anonymity-sim run --scenario current --reads 960 --flows 16 --hop-delay 150 --users 50 --days 30 --worlds 12 --level edges --linkage flow-day --seed 8
anonymity-sim run --scenario current --users 500 --days 30 --worlds 6 --trials 200 --level edges --linkage flow-day --seed 3
anonymity-sim run --scenario mixnet-no-cover --users 500 --days 7 --worlds 6 --seed 3
```
Other rows: the same with the profile values of the table, seeds 2 to 8.
