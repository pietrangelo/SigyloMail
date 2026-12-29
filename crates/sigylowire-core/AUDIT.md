# Audit checklist: `sigylowire-core`

Reference: [RFC 0001](https://github.com/pietrangelo/SigyloMail/pull/3). This is an internal review by whoever wrote the code, plus an internal adversarial review. It is not an independent audit.

Legend: ✅ verified by a test or by the compiler · 👁 checked by reading the code · ⚠️ open limit

## Allocations

| | Point | Where |
|---|---|---|
| 👁 | Reading a frame neither copies nor allocates: `Frame` borrows the receive buffer | `core/frame.rs` |
| 👁 | No allocation depends on a received length: all sizes are constant | `core/layout.rs` |
| 👁 | Plaintexts use a heap block of fixed size, which does not grow and so leaves no copies from reallocation | `core/plaintext.rs` |
| ✅ | The anti-replay memory has a cap per epoch and is freed when the epoch closes | `advancing_the_clock_frees_capacity` |
| ⚠️ | The set of tags grows by doubling: with millions of tags, reallocation stops the node for a moment. To be measured before deciding whether to reserve everything at start-up | `application/in_memory_replay_guard.rs` |

## Errors and timing

| | Point | Where |
|---|---|---|
| ✅ | Every discard has the same text and no linked cause. The cause can be read only with `reason()`, for aggregate metrics | `every_discard_cause_looks_the_same_from_outside` |
| ✅ | `Debug` does not show plaintexts, requests, destination or frame bytes. `NodeId` on its own can still be printed | `debug_output_*` |
| ✅ | The core builds the forwarded frame: destination equal to `next`, filler rewritten in full (SW-035) | `a_forwarded_frame_carries_the_next_layers_and_only_new_filler` |
| ✅ | No key is used for frames already ruled out by the public fields | `no_key_is_used_for_another_node_another_link_or_a_closed_epoch` |
| ✅ | The tag is registered only after the header is authenticated, and the payload is opened only after the registration. The type `Opened` prevents skipping the step | `a_flip_in_any_authenticated_bit_…`, `a_copy_with_a_changed_payload_burns_the_tag` |
| ✅ | The core builds the DELIVER frame: epoch of the opened frame, `surb_id` and zeros as destination, header all new from the generator, payload as it is and unchecked (§6.5) | `a_reply_leaves_as_a_deliver_frame_for_its_session`, `a_reply_keeps_the_epoch_of_its_frame`, `a_reply_carries_only_new_filler_in_its_header`, `a_changed_payload_reaches_the_client_as_it_is` |
| ✅ | The mailbox reaches command, SURB and body only through `Delivery::into_parts`, which fails if the epoch of the SURB is not that of the frame (SW-047, first half) | `a_surb_of_another_epoch_makes_command_and_surb_unreachable`, `a_malformed_request_with_a_foreign_surb_gets_no_answer`, `the_surb_is_compared_with_the_frame_and_not_with_the_clock`; `compile_fail` examples of `Delivery` |
| ✅ | The same `Surb` value cannot go into two requests: no `Clone`, and `Request::new` consumes it (SW-038) | `compile_fail` examples of `Surb` |
| ✅ | A `Request` value cannot be copied: no `Clone` (SW-038) | `compile_fail` example of `Request` |
| ✅ | The epoch of a request is that of its SURB, read from its four bytes and from no other, even if the request is malformed (SW-021) | `a_request_has_the_epoch_of_its_reply_block`, `only_the_four_bytes_of_the_epoch_decide_it` |
| ⚠️ | The types do not stop whoever copies a SURB through its bytes or its public fields, or a request through its bytes. The mailbox then sees one SURB twice | `core/surb.rs`, `core/request.rs` |
| ✅ | A malformed request (unknown `op`, zero included, or any single bit of bytes 1–3) still gives its SURB, so the mailbox can refuse it. The refusal is `80 02 00 00` and then zeros, and names no command (SW-037) | `a_malformed_request_is_delivered_with_its_reply_block`, `a_malformed_request_is_refused_with_op_zero_and_nothing_else`, `a_response_to_a_command_names_it` |
| ✅ | The client reads a response with `op` zero as malformed, whatever its status (SW-037) | `a_response_with_op_zero_is_malformed_to_the_client` |
| ✅ | A malformed response has a single error, without a cause, and a request is never read as a response | `core/response.rs` |
| 👁 | Unpadding always reads the whole block and compares with `subtle`. The actual timing has not been measured | `core/padding.rs` |
| ⚠️ | The total time of `accept` reveals at which step it stopped, because every step costs more. Whoever observes the node closely can tell a replay from a forgery. Never answering hides this on the network, not on the same machine | `application/ingress.rs` |
| ⚠️ | The tag lookup is not constant-time. Tags derive from a secret and the set uses a hash with a random key, so no useful tag can be obtained from it | `application/in_memory_replay_guard.rs` |

## Size limits

| | Point | Where |
|---|---|---|
| ✅ | Every length from 0 to 16,385 other than 16,384 is discarded | `every_length_but_the_exact_one_is_rejected` |
| ✅ | The sum of the fields equals the frame, and at most two epochs are open: checked at compile time | `core/layout.rs` |
| ✅ | Padding: every length from 0 to 6,102 makes the round trip, 6,103 is refused, every non-zero padding byte is refused | `core/padding.rs` |
| ✅ | Maximum delay of 600,000 ms enforced by the type `HopDelay` | `a_hop_delay_never_exceeds_the_maximum` |
| ✅ | A SURB is written and read at the offsets of §6.5, a response at those of §6.4 | `core/surb.rs`, `core/response.rs` |
| ✅ | The keys of a reply expire exactly 10,800 s after the end of the epoch window (SW-038) | `reply_keys_expire_three_hours_after_the_window` |
| ✅ | Epochs saturate at both ends, without overflow | `the_window_saturates_at_both_ends_of_time` |
| ✅ | A running node receives the key of a new epoch and keeps the keys and tags of those still open. It moves the clock forward first: the key of a closed epoch, even if it arrives late or after a restart, does not reach the opener (SW-022, SW-042) | `a_key_installed_while_running_opens_its_epoch_and_keeps_the_rest`, `a_key_for_a_closed_epoch_never_reaches_the_opener`, `a_late_key_is_judged_by_the_clock_of_its_arrival`, `a_restarted_node_takes_keys_only_for_epochs_never_opened` |
| ✅ | When the set is full, new tags are refused and none is evicted | `a_full_epoch_refuses_new_tags_and_forgets_none` |

## Panics and memory

| | Point | Where |
|---|---|---|
| ✅ | Zero `unsafe` (`forbid`). `unwrap`, `expect`, `panic!`, indexing and unchecked arithmetic are lint errors in production code | `Cargo.toml` |
| 👁 | `split_at` and `copy_from_slice` remain, which cannot fail: the lengths are constant | `core/request.rs`, `core/surb.rs` |
| 👁 | The key of a SURB, the encoded SURB, requests and responses are `Plaintext`. The header of a SURB is not wiped: it travels as it is | `core/surb.rs`, `core/request.rs`, `core/response.rs` |
| 👁 | Plaintexts are wiped on drop with `zeroize::Zeroizing`. No test observes it: that would require reading freed memory, that is, `unsafe` | `core/plaintext.rs` |
| ⚠️ | Whoever calls `Request::new` or `Response::new` keeps their own copy of the body and must wipe it themselves. The same goes for the bytes given to `Surb::from_bytes` | `core/request.rs`, `core/response.rs`, `core/surb.rs` |

## Limits to know

- **There is no cryptography here.** `FrameOpener` is an interface: `sigylowire-mix` implements it with the libraries of `sigylowire-crypto`. The tests of this crate fill it with HKDF-SHA256 and ChaCha20-Poly1305, which are not the suite of the RFC and are not post-quantum: they serve to make the tests on altered bits real, not to validate X-Wing or LIONESS.
- **An altered payload is discovered only at the last node**, and the header's filler is not authenticated. The format provides for this (SW-035, SW-036).
- **Whoever alters the payload on the way burns the tag of the genuine frame.** This follows from the normative order of §6.7. Whoever can do it could also discard the frame.
- **The clock is trusted.** If it jumps forward, the node destroys the keys of the current epochs and the window does not go back: this avoids replays, but stops the node. Checking the time is up to the caller.
- **The filter is in memory.** After a restart, `EpochWindow::resuming_after` is used with the epoch saved by `EpochLog` (SW-042): the node refuses everything until the next key, for about an hour. If that number is missing, the caller must generate new keys: the core cannot notice.
- **The caller brings the new keys**, with `NodeIngress::install_key`, before their epoch opens. Without a key, every frame of that epoch is discarded.
- **Without traffic**, `NodeIngress::advance_to` must be called at least once per epoch, otherwise expired keys stay in memory.
- **The first hop of a SURB is not checked here** (SW-047, second half). The core does not have the epoch document: the node MUST check that it is an L1 mix of that epoch before running the command.
- **Refusing is up to the node.** The core tells it that a request is malformed and builds the refusal. That the node then runs nothing and sends it (SW-037) is not covered here.
- **The wait of the mailbox** (SW-048) is up to the node.
- **Sessions are up to the node.** `Admitted::DeliverToClient` names one that may be unknown or closed: the caller drops the reply and stays silent.
- **The content of a response is not judged here.** That it answers the command that was sent, and that the unused tail of its body is zero (SW-037), are checks of the client, still to be written.
- **The rate limit per link** (§6.7, step 3) is up to whoever calls `accept`.

## Dependencies

| Crate | Why |
|---|---|
| `thiserror` 2 | typed errors without boilerplate |
| `rand_core` 0.10 | only the trait `CryptoRng`: the caller provides the generator |
| `subtle` 2.6 | comparisons without conditional jumps, instead of hand-written masks |
| `zeroize` 1.9 | wiping that the compiler cannot remove |
| `chacha20`, `chacha20poly1305`, `hkdf`, `sha2` | only in the tests |
