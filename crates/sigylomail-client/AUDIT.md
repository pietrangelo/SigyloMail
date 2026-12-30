# Audit checklist: `sigylomail-client`

Reference: [RFC 0003](../../rfcs/0003-e2e-session.md) and [RFC 0002](../../rfcs/0002-workspace.md), §6.4. For now this crate holds only the end-to-end session.

**The ratchet is our own. It has not been audited, no published proof covers it, and it is not ready to protect real people. Before any real use it needs a review by an external cryptographer**, starting from the questions in §13 of RFC 0003. This page is an internal review: tests and code were written by different agents, both internal to the project. **It is not an independent audit.**

Legend: ✅ verified by a test or by the compiler · 👁 checked by reading the code · ⚠️ open limit

Tests without a path are in `src/`, next to the code or in `application/session/tests.rs`, and use a fake suite. Those marked *crypto* are in `sigylowire-crypto/tests/` and use real cryptography.

## Handshake and ratchet

| | Point | Where |
|---|---|---|
| ✅ | A whole conversation, byte for byte, matches a Python implementation written from the text without this code | *crypto*, `session_vectors.rs` |
| ✅ | The modulus check of the block comes before any derivation and any randomness (SW-110) | `a_block_with_a_non_canonical_kem_key_is_never_used` |
| ✅ | A block that nobody has verified does not reach the handshake (SW-110) | `compile_fail` example of `session` |
| ✅ | An X25519 key that contributes nothing gives no session and no step (SW-111) | `a_block_whose_x25519_keys_contribute_nothing_gives_no_session`, `a_reply_whose_x25519_keys_contribute_nothing_is_refused`, `a_ratchet_key_that_contributes_nothing_is_diverged` |
| ✅ | The secrets of the handshake are in no saved state (SW-112) | `the_secrets_of_the_handshake_are_in_no_saved_state` |
| ✅ | Every root step descends from the one before, and the even ones from 2 on from a KEM secret too (SW-113) | `every_step_descends_from_the_one_before_and_the_even_ones_from_a_kem_secret`, `an_even_step_without_its_kem_secret_is_refused` |
| ✅ | The keys of a step are born at its first send and serve for that step only (SW-114) | `a_ratchet_key_is_born_at_the_send_and_lasts_one_step` |
| ✅ | No pair of envelope keys encrypts two plaintexts, not even after a crash or in two copies of a state (SW-115) | `two_copies_of_a_state_never_share_a_key_for_two_plaintexts`, `a_crash_while_sending_releases_nothing_unsaved_and_repeats_no_key` |
| ✅ | The recovery table of §11 holds in the fake suite, where whoever steals a state knows exactly what follows from it | `mod theft` |
| ⚠️ | That is a test of the transitions, not a proof of the cryptography | |

## Invitation

| | Point | Where |
|---|---|---|
| ✅ | The keys of an invitation in memory open a single session: `accept` takes them, a refusal or a failed save gives them back, a `commit` ends them (SW-125) | `an_invitation_consumed_by_a_commit_opens_no_second_session`; `compile_fail` example of `session` |
| 👁 | A `NewAcceptance` dropped without `commit` loses the keys in memory, not the saved ones | `machine.rs` |

## Refusals

| | Point | Where |
|---|---|---|
| ✅ | A malformed envelope, an impossible step, another digest and a duplicate are refused with zero derivations (SW-116, SW-120, trap A05) | `malformed_envelopes_are_diverged_before_any_derivation`, `a_step_out_of_reach_is_diverged_before_any_derivation` |
| ✅ | A refusal leaves the state as it was. All the bits of an envelope count, in steps 0, 1 and 2 (SW-117, SW-121) | `every_flipped_bit_of_*` |
| ✅ | The most expensive refusal costs one root step and 3999 chain steps (SW-121) | `a_refusal_costs_at_most_one_root_step_and_3999_chain_steps` |
| ✅ | A library that fails is not a refusal, and changes nothing | `a_failing_library_*` |
| 👁 | The digests of the steps are compared with `subtle`. They are public values: it is a precaution | `values.rs` |
| ⚠️ | The time of a refusal tells its cause: a duplicate is free, a forged tag costs the derivations. The network must not see it: it is up to the client, still to be written, to send the ACK_DELETE at a time that does not depend on it (SW-124) | `receiving.rs` |

## State

| | Point | Where |
|---|---|---|
| ✅ | Nothing comes out of an operation before the store has saved it, and the session changes only afterwards (SW-118, SW-121, SW-122, trap D06) | `a_crash_while_*`; `compile_fail` examples of `session` |
| ✅ | One operation at a time on a session, which has no `Clone` (SW-128) | `compile_fail` examples of `session` |
| ⚠️ | The types do not prevent every copy: `import(export())`, or reading the same record twice, gives a second session, and so a fork. The same goes for the keys of an invitation. A single owner is the responsibility of the store and of whoever calls it (SW-128) | `machine.rs`, `keys.rs` |
| 👁 | A state cannot contradict itself: step, position and keys of our chain come from its last envelope. Whether a reply is due follows from the position of the peer's chain and from our step not being open, both saved | `state.rs` |
| ✅ | Skipped keys and closed steps are bounded in number and in days, and a used key is gone (SW-126, SW-127) | `mod time` |
| ✅ | One state has one saved form. Truncated, extended, unsorted, too long, expired or impossible states are refused | `a_truncated_or_extended_record_is_corrupt`, `saved.rs` |
| ⚠️ | A saved form is not authenticated here, and its reader does no cryptography: it does not notice another key of the right length. The encrypted store, still to be written, must authenticate it | `saved.rs` |
| ⚠️ | A disk image taken back to an earlier moment is not recognised (RFC 0003, §10) | |

## Memory

| | Point | Where |
|---|---|---|
| ✅ | Secrets have no `Clone` and no `==`, and `Debug` does not show them | `debug_output_never_shows_a_secret` and, for every secret type, saved form, key pair and session, the `Lacks` example of `session` |
| 👁 | Secrets live on the heap and are wiped on drop. The buffer of a saved form is measured first, so it never grows (trap R06) | `values.rs`, `codec.rs` |
| 👁 | Every operation works on a copy of the whole state, secrets included, through a trait private to the crate. The copy that loses is wiped | `values.rs` |
| ⚠️ | Building a secret takes its bytes by value: copies may remain on the stack. The same goes for reading a saved form | `values.rs`, `codec.rs` |
| ⚠️ | No test observes the wiping: that would require reading freed memory, that is, `unsafe` | |

## Limits to know

- **The 7-day notice of SW-129 is not implemented.** The session only exposes the recovery day: showing the notice is up to the client, still to be written.
- **All the limits of RFC 0003, §12, apply.**
- **Constant time has not been measured.**
- **The day and the random generator are trusted.** The caller provides both.
- **`VerifiedBlock::assume_verified` believes its caller.** The invitation module, which will do the checks of SW-130, does not exist yet.
- **The Quint model that RFC 0003 mentions is not in the repository yet,** and nothing compares it with this code.

## Dependencies

`sigylowire-core`, `rand_core` (only the traits), `subtle`, `thiserror`, `zeroize`. No cryptographic library: the primitives come in through the ports, and their state is in the [checklist of `sigylowire-crypto`](../sigylowire-crypto/AUDIT.md).
