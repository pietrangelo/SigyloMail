---
name: sigylowire-slice
description: Take a SigyloWire or SigyloMail behaviour from the test to the pull request with TDD. Use it for a new feature, a bug fix, a regression test or a refactoring in the workspace crates.
---

# One slice at a time

A slice is one observable behaviour, from the domain type to the test that proves it. If describing it takes an "and", it is two slices.

## Cycle

The coordinator does step 1, the final gate and the pull request. Model and Red go to one agent each, Green and Beautiful together to another, Attack to another, the verification of the findings to yet another, according to the rule [Isolated agents](../../../AGENTS.md#isolated-agents).

1. **Name.** Find the rule in the specification and the terms in the [glossary](../sigylowire/references/domain.md). If the rule is missing, ask: do not invent it in the code.
2. **Model**, only if the flow needs it. It does when its correctness depends on order: two or more actors, or a crash, a retry, a clock, an expiry or a single-use thing. A pure function or a format does not. Write or extend the [Quint model](../../../models/README.md) with its `reach`, `mutant` and `holds` lines. When the code exists, its traces are replayed against it. If a property falls, stop: it is a finding on the specification.
3. **Red.** Write a test that describes the behaviour and, in the `adversary` module next to it, one for whoever tries to abuse it. Add only the signatures needed to compile: a test that does not compile is not red yet. Watch them fail for the expected reason.
4. **Green.** Write the minimum code that makes it pass, with the forms of the [`sigylowire`](../sigylowire/SKILL.md) skill and in the right ring of the [Rosette](../sigylowire/references/rosette.md).
5. **Beautiful.** Remove duplication, rename, shorten. The tests do not change in this step.
6. **Attack.** Apply [`sigylowire-adversary`](../sigylowire-adversary/SKILL.md) to the diff. Every confirmed problem goes back to step 3 as a test, or to step 2 if it is about order.

A test that is already red or already in main is not changed to make it pass. If it is the test that is wrong, correct it in a separate commit that cites the rule of the specification.

## Where the tests live

| Test | Where |
|---|---|
| Values and format | at the bottom of the `core/` file, `mod tests` |
| Use cases | `application/tests.rs`, with the doubles of `application/fakes.rs` |
| Abuse | `mod adversary` inside the test module it concerns |
| Fixed format vectors | `tests/` of the domain |
| Replay of the traces of a model | `tests/mbt_<model>.rs` of the crate |
| Real libraries and cryptographic vectors | `tests/` of the adapter |

A double can also lie: a dishonest `FrameOpener` or a broken store says more than one that cooperates.

## Which tests

| You touch | You need at least |
|---|---|
| Reading or writing bytes | round-trip, every truncation, every bit-flip, fixed vector |
| Filter or window | replay, out of order, epoch boundary, full filter |
| Keys or ratchet | out of order, crash before sending, redacted `Debug` |
| Network responses | same outcome and same size for every cause |
| Client reads and deletions | same traffic with mail and without |
| Reported bug | first the test that reproduces it |

The name of the test is the rule in sentence form: `a_forged_frame_does_not_burn_the_tag_of_the_real_one`, not `test_replay_2`. Time and randomness come in from the test, never from the environment.

Fixed vectors change only when the specification changes, never by regenerating them from the code they verify. If one breaks, fix the code. If the format change is intended, go through the specification first, which decides the version or `suite`; then update the vector.

## Final gate

During the cycle run only the tests of the crate you touched (`cargo test -p <crate> <name>`). At the end, once, the same checks as the CI:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo run --locked -p architecture-guard
cargo test --workspace --locked
sh tools/check-skills.sh
(cd models && npm ci --ignore-scripts && ./check_test.sh && ./check.sh && ./gen_traces.sh)
```

After the last line, `git status` must show no trace that is not committed.

In the pull request write: rule of the specification, tests added, attacks tried and their outcome, remaining limits.
