# Models (Quint)

Models of the flows whose correctness depends on the order of events, written in [Quint](https://quint-lang.org). This page owns everything about models. The decision to write one is step 2 of [`sigylowire-slice`](../.claude/skills/sigylowire-slice/SKILL.md).

## What a model tells us

**It finds** holes in the logic of a flow: a crash between two steps, a late or repeated message, a clock set back, a token spent twice, two parties who believe different things. It tries orders that nobody would think of testing, and gives the exact steps that lead to the problem.

**A green model does not prove:**

- **Cryptography.** It is an oracle: a header opens or it does not.
- **Anonymity.** A model can show that one event reveals another. It says nothing about statistics, volumes or traffic analysis.
- **Every case.** Simulation is random. Apalache covers every case, but only up to a number of steps and on a small instance.
- **The Rust code.** The model is a second description of the flow. Only replayed traces compare it with the code, and only on those traces.
- **What was left out.** The header of each model lists it. Read it before relying on a result.

## The models

One row for each plan. The header of the `.qnt` file says what is modelled and what is not. The properties, mutants and known limits are in the plan.

| Model | Flow | RFC 0001, unless named | Traces replayed on the code |
|---|---|---|---|
| [`node_replay`](node_replay.qnt) ([plan](node_replay.plan)) | a node admits frames, across restarts and with a wrong clock | §5.1, §6.7 | yes: [`mbt_node_replay.rs`](../crates/sigylowire-core/tests/mbt_node_replay.rs) |
| [`ratchet`](ratchet.qnt) ([plan](ratchet.plan)) | the counters of an E2E session: loss, repeats, crashes, the cap, one rollback | [RFC 0003](../rfcs/0003-e2e-session.md) §6 to §11 | not yet: the code is in `sigylomail-client` |
| [`ratchet_secrecy`](ratchet_secrecy.qnt) ([plan](ratchet_secrecy.plan)) | what one copy of the state of an E2E session reveals, and until when | [RFC 0003](../rfcs/0003-e2e-session.md) §3 to §5, §7, §9, §10, §11 | not yet: the code is in `sigylomail-client` |
| [`slot_lifecycle`](slot_lifecycle.qnt) ([plan](slot_lifecycle.plan)) | a message in its two replicas, from deposit to deletion | §5.2, §7.3, §8.1 to §8.3, §9.3, §10, §14 | no code yet |
| [`surb_replies`](surb_replies.qnt) ([plan](surb_replies.plan)) | a command, its reply through a SURB, and the retry | §5.1, §6.5, §6.7, §8, §10, §14 | not yet: only the reply codec exists |
| [`surb_timing`](surb_timing.qnt) ([plan](surb_timing.plan)) | the time budget of a round trip and the life of the reply keys | §5.1, §6.5, §10 | not yet: only the reply codec exists |

Without a replay, the model checks the text of the RFC, nothing else.

## Running

You need Node 18 or later. From `models/`:

```sh
npm ci --ignore-scripts      # Quint, at the version of package-lock.json
./check.sh                   # every plan, by simulation
./check.sh node_replay       # one plan
./check.sh --verify          # also Apalache: needs a JVM, downloads Apalache once
./gen_traces.sh              # rewrites traces/ from the `trace` lines
./check_test.sh              # after a change to check.sh or gen_traces.sh
cargo test --locked -p sigylowire-core --test mbt_node_replay   # replays the traces
```

The header of [`check.sh`](check.sh) lists the environment variables. For a longer search, raise `SAMPLES` and change `SEED`.

CI runs the simulation, with fewer samples on a pull request than in the weekly run. It never runs Apalache: run `--verify` by hand when you change a model that has `verify` lines, and write the result in the pull request.

CI also regenerates the traces and fails if they differ from the committed ones. Generate them with the default seed and backend, then commit them with the model.

## The plan

`<model>.plan` says what is run. One check per line, `#` starts a comment.

| Line | Passes when |
|---|---|
| `holds <instance> <step> <property>` | no violation is found |
| `reach <instance> <step> <W_name>` | the scenario happens. `W_name` is its negation, so it must be violated |
| `limit <instance> <step> <property>` | the property is violated: a limit we know about |
| `mutant <module> <step>[,<step>...] <property>` | the bug breaks the property under at least one of the steps |
| `verify <instance> <property> <depth>` | Apalache finds no violation up to that depth, always with `step` |
| `trace <name> <instance> <step> <W_name>` | `gen_traces.sh` writes a trace that ends in the scenario |
| `trace <name> <instance> <step> seed=<n>` | the same, for a random walk |

`mutant` modules live in `<model>_mutants.qnt`, everything else in `<model>.qnt`. A line may end with `steps=<n>` and `samples=<n>`.

The checker fails closed. It refuses:

- a line it cannot read, a name that does not exist, an error of Quint, a missing file;
- a plan without at least one `holds`, one `reach` and one `mutant`;
- a `holds` on a step that is never enabled;
- a property under `holds` that no `mutant` line targets. A list, `val name = and { A, B }`, is covered when each member is. `all_properties` must be such a list.

It does not check that every property has its own `reach` line, nor that a `limit` is explained. Those are for the author and the reviewer.

Without `--verify`, `check.sh` checks only the names in `verify` and `trace` lines.

## Writing a model

1. **Decisions, not bytes.** Model who does what and when. Leave out formats and sizes.
2. **The header** says what is modelled, what is left out and what the model cannot show.
3. **One action, one atomic step** of the real node or client. Crashes and other actors can then come between any two steps.
4. **Real names and values.** Use the terms of the [glossary](../.claude/skills/sigylowire/references/domain.md). Constants have the value of the RFC and, where it exists, the name used in the `layout` module.
5. **Every property cites its rule:** an `SW-nnn` requirement, a section or a [trap](../.claude/skills/sigylowire/references/traps.md).
6. **Every property can fail.** It has a mutant, and the mutant is a bug that someone could really write.
7. **Every property is exercised.** Its scenario has a `reach` line, so it does not hold only because nothing happened.
8. **Never weaken a property to make it pass.** If you must narrow it, say why and add a `limit` line where the wider version fails.
9. **Small and readable beats complete.** Two short models are better than a large one. Keep the plan quick: CI runs it on every pull request.
10. **When the code exists, replay the traces** in `crates/<crate>/tests/mbt_<model>.rs`. After every step, compare the state of the code with that of the model. The test also checks that both use the same constants.

A new model needs its two `.qnt` files, its plan and a row in the table above. CI finds it by itself.

## From a finding to a fix

A property that fails is a finding about the RFC, the code or the model itself.

1. **Trace.** The author writes the shortest sequence of steps in plain words and names the sentence or function at fault. The status is "hypothesis". The plan gets a `limit` line with a comment, so that the finding stays visible.
2. **Verification.** An agent that is not the author follows the trace on the RFC or on the code. If the model is wrong, the model is corrected.
3. **Change.** A confirmed finding changes the RFC. If the code is wrong instead, it becomes a failing test, as in [`sigylowire-slice`](../.claude/skills/sigylowire-slice/SKILL.md).
4. **Closure.** The model follows the new text and the `limit` line becomes `holds`, with a mutant that brings the old behaviour back.

A `limit` that we decide to accept stays in the plan, and the RFC declares it. The checker keeps both kinds honest: when the property stops failing, the `limit` line fails.

## Known risks of the tools

- **`tar`.** Quint 0.35.1 depends on a version of the npm package `tar` with open advisories, and its version range allows no fixed release. We use it only to unpack Apalache, which CI never does.
- **Apalache.** Quint downloads it from GitHub over HTTPS and does not check it against a hash. The first `--verify` therefore trusts that release. Run it on a machine without secrets.
- **`QUINT_BACKEND=rust`** is faster, but downloads another binary that is not checked by hash either. CI uses the default, `typescript`.

When Quint is updated, check these three points again.
