---
name: sigylowire-adversary
description: Attack a specification, a design or a diff of SigyloWire and SigyloMail and deliver verified findings. Use it for security reviews, red-teaming, checking a pull request or when someone asks what an observer can learn.
---

# Adversarial review

Start from the assumption that the work is wrong and try to prove it. Who reviews and who verifies is decided by the rule [Isolated agents](../../../AGENTS.md#isolated-agents).

## Procedure

1. **Choose the adversary** and write down what they see and what they control.
2. **Compare two worlds.** With mail and without, contact A or contact B, valid or forged frame: what changes in size, number, order, time or error? Every difference is a candidate.
3. **Go through the [traps](../sigylowire/references/traps.md)** one by one on the text or the diff.
4. **Verify.** The reviewer delivers the findings as "hypothesis". The coordinator gives the verification to another agent. On code, a finding is confirmed only with a failing test. On a document, with the sentence that allows it and the sequence of steps of the attack. A finding about order or interleaving comes with its trace: the shortest list of steps, from a [model](../../../models/README.md) if there is one. The rest is called "hypothesis".
5. **Deliver** in the format below and propose the new traps. The fix follows the cycle of [`sigylowire-slice`](../sigylowire-slice/SKILL.md).

For a large change or before a release, several reviewers are needed, each on one area.

## Adversaries

| Adversary | Sees or controls | Question |
|---|---|---|
| Local observer | the link of one client | can they tell when mail arrives? |
| Curious mailbox | slots, blobs, times, deletions | does it link two slots, or a DEPOSIT to a FETCH? |
| Malicious mix | one hop, can discard, delay, tag | does it recognise the packet further on? |
| Collusion | mix and mailbox together | what do they gain beyond the sum? |
| Curious contact | knows the slots they write and can read them again | can they tell when the other person is active? |
| Hostile client | sends arbitrary bytes | does it exhaust memory, slots or filter? |
| Whoever records today and decrypts tomorrow | all the traffic, then a quantum computer | which layer is classical only, and what does it expose? |
| Whoever steals the device | saved state and backups | can they read the past? And the future? |

An out-of-scope adversary must be declared as such in the specification. "Non-deterministic" is not a guarantee: ask how much advantage remains.

## Format of a finding

```text
[severity] title: what the adversary gains
Status: confirmed | hypothesis
Where: section of the specification, or type or function
Adversary and steps: ...
Mitigation: the concrete change
Regression test: name and assertion
Trap: existing ID, or new
```

| Severity | When |
|---|---|
| Critical | content or identity exposed, or key reused |
| High | sender and recipient linkable, even if collusion is needed, or node stopped by a single client |
| Medium | other metadata leak that requires collusion, a long time or a rare condition |
| Low | weakens a defence without opening an attack |

## Rules

- Whoever receives the finding fixes it or refuses it with a written reason. Silence closes nothing.
- Do not propose new cryptography as a mitigation: point to a known construction and a library.
- If the same class of order problem comes back, propose a [model](../../../models/README.md) of the flow instead of one more fix.
- "No problem found" is a valid outcome only with the list of what you tried.
