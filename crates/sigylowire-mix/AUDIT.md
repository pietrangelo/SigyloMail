# Audit checklist: `sigylowire-mix`

Reference: [RFC 0001](../../rfcs/0001-sigylowire-v0.1.md), §6.2, §6.3, §6.5 and §6.7. This is an internal review: tests and code were written by different agents, both internal to the project. **It is not an independent audit.**

The composition of the layers is ours. It follows Outfox with three differences (Q1 in §16 of the RFC) and nobody has verified that its proof still holds. **Before any real use, a review by an external cryptographer is needed.**

Legend: ✅ verified by a test or by the compiler · 👁 checked by reading the code · ⚠️ open limit

Tests without a path are in `src/`, next to the code or in `application/tests.rs`, and use a fake suite. Those marked *crypto* are in `sigylowire-crypto/tests/` and use real cryptography.

## Format and derivation

| | Point | Where |
|---|---|---|
| ✅ | Labels, context and lengths of the keys are those of §6.2, both in the node and in the sender | `a_node_derives_its_keys_as_in_the_specification`, `the_sender_derives_the_keys_of_every_node` |
| ✅ | The whole frame matches that of a Python implementation written from the RFC, built and opened at the four hops | *crypto*, `frame_vector.rs` |
| ✅ | A layer opens only for its node, its position and its epoch, even with the same private key | `a_layer_opens_only_for_its_node_position_and_epoch` |
| ✅ | The MAC covers prefix, ciphertext, routing and all the next layers | `every_layer_seals_the_routing_and_all_the_layers_after_it` |
| ✅ | Every sending encapsulates again for every node. A command sent again with its own SURB has only prefix and destination in common with the first sending, on the way in and on the way back (SW-033, SW-088) | `a_frame_takes_four_draws_from_the_edge_back_to_the_first_mix`; *crypto*, `a_request_sent_again_with_its_own_surb_shares_nothing_with_the_first` |
| ✅ | The same `Request` value cannot be sent twice: `wrap` consumes it, also when it fails, and it has no `Clone` (SW-038) | `compile_fail` examples of `FrameBuilder::wrap` and, in `sigylowire-core`, of `Request` |
| ✅ | The frame of a request takes the epoch of its SURB, in the prefix and in the keys. `wrap` accepts no other, so the two cannot differ (SW-021, SW-047) | `a_request_travels_in_the_epoch_of_its_reply_block`; *crypto*, `a_request_that_leaves_after_the_switch_keeps_the_epoch_of_its_reply_block` |
| ⚠️ | The types do not stop whoever copies a SURB through its bytes or its public fields, or a request through its bytes. The two replies then share their header, and the first mix drops the second | *crypto*, `a_request_copied_through_its_bytes_gets_one_reply_and_links_the_two` |
| ⚠️ | Nor do they stop whoever sends the bytes of an `OutgoingFrame` again: the two frames are identical on the link. No test covers it on this side | `builder.rs` |
| ✅ | After the next layers the header field contains only zeros, before `sigylowire-core` writes the filler | `a_relay_holds_only_zeros_after_the_next_layers` |
| ✅ | A route does not repeat a node and does not exceed 540,000 ms in total, although one hop alone may take 600,000 (SW-044, SW-084) | `a_node_cannot_appear_twice`, `delays_may_add_up_to_the_maximum_and_no_further` |
| ✅ | A SURB has the layers of a request: same routine, same labels, a new encapsulation per node. Only the routing of the edge differs, with `session_id` and `surb_id` | `the_layers_of_a_surb_derive_their_keys_like_those_of_a_request`, `every_layer_of_a_surb_seals_its_routing_and_the_layers_after_it`, `a_surb_takes_its_identifier_its_key_and_four_draws_in_this_order` |
| ✅ | The response leaves under the key derived from `ks`, with the header, the epoch and the first hop of its SURB (§6.5) | `a_response_leaves_under_the_key_and_the_header_of_its_surb`, `a_reply_leaves_in_the_epoch_of_its_surb` |
| ✅ | SURB, response frame, hops, DELIVER payload and opening match a Python implementation written from the RFC | *crypto*, `reply_vector.rs` |

## Order and errors

| | Point | Where |
|---|---|---|
| ✅ | If the MAC is forged, the node decrypts nothing and does not register the tag. The genuine frame still passes (SW-034, SW-040) | `a_forged_mac_stops_the_node_before_anything_else`; *crypto*, `a_change_in_any_authenticated_byte_is_refused_and_burns_nothing` |
| ✅ | The payload is decrypted only after the replay check | `the_payload_is_not_touched_before_the_replay_check` |
| ✅ | Invalid routing in an authentic header is refused before registering the tag (SW-044, SW-045) | `forbidden_instructions_are_refused_before_their_tag_is_registered`; *crypto*, `an_authentic_header_with_forbidden_instructions_is_refused` |
| ✅ | The success of the KEM does not count as authentication | `a_wrong_secret_is_caught_by_the_mac` |
| ✅ | Without the key of the epoch the node performs no decapsulation | `an_epoch_without_a_key_costs_no_decapsulation` |
| ✅ | Every refusal returns `AuthenticationFailed`, without a cause: it is the only error that the type allows | `opener.rs` |
| ✅ | If the suite fails nothing comes out: no frame from the sender, no instruction or action from the node. A key that was not derived never becomes a key of zeros | `no_frame_leaves_if_a_key_was_not_derived`, `no_frame_leaves_if_a_payload_layer_was_not_added`, `a_node_that_cannot_derive_a_key_refuses_the_header`, `a_node_that_cannot_decrypt_the_payload_does_nothing_with_it` |
| 👁 | The 16 zeros are compared with `subtle`, by the edge for a request and by the client for a response. That all of them count is verified by tests, the timing is not | `the_edge_refuses_a_payload_that_does_not_open_with_zeros`, `every_check_byte_and_every_fixed_byte_of_the_cell_counts` |
| ✅ | The gateway neither checks nor notices an altered payload: it removes its layer and passes the rest on (§6.3) | `the_gateway_only_removes_its_layer`, `the_gateway_passes_on_a_changed_payload_without_noticing` |
| ✅ | A SURB cannot be used for two responses: `respond` consumes it (SW-038). A mailbox that kept the bytes is stopped by the first mix | `compile_fail` example of `FrameBuilder`; *crypto*, `a_mailbox_that_answers_twice_is_heard_once` |
| ✅ | Every malformed request gets the same refusal, which leaves like any other response (SW-037) | `every_malformed_request_gets_the_same_refusal` |
| ✅ | The client removes the keys of a reply before opening it. They are gone even if the payload is altered, the suite fails or a library panics (SW-038) | `the_keys_are_gone_before_the_payload_is_opened`, `a_bad_payload_burns_the_keys_of_its_reply`, `a_failing_suite_opens_nothing_and_burns_the_keys` |
| ✅ | Unknown identifiers and frames of another kind burn nothing. An identifier already pending is refused and the first reply stays | `an_unknown_identifier_opens_nothing_and_burns_nothing`, `a_frame_of_another_kind_opens_nothing_and_burns_nothing`, `a_repeated_identifier_is_refused_and_the_first_reply_stays` |
| ✅ | For the client every failure is the same `None`: it is the only one that the type allows | `pending.rs` |
| 👁 | After opening, the client judges zeros and cell both, and only then looks at the results. The timing has not been measured | `pending.rs` |
| ⚠️ | Timing tells an unknown identifier from a known one, because only the second costs five passes of the cipher. The gateway that delivers the frame already knows which identifiers it received | `pending.rs` |
| ⚠️ | Timing reveals at which step the opening stops: epoch without a key, forged MAC, altered payload. As in `sigylowire-core`, the network receives no answers, but whoever observes the machine can tell them apart | `opener.rs` |

## Keys and memory

| | Point | Where |
|---|---|---|
| ✅ | Forgetting an epoch destroys its key at once, and that epoch does not accept another one (SW-022) | `forgetting_an_epoch_drops_its_key_and_no_other`, `a_forgotten_epoch_never_gets_a_key_again` |
| ✅ | An epoch has a single key: the second is refused and the first stays | `an_epoch_takes_a_single_key` |
| ✅ | A running node receives the key of the next epoch and still refuses the replays of the current one (SW-022) | *crypto*, `a_key_installed_while_running_opens_the_next_epoch`, `a_key_for_a_closed_epoch_is_refused_through_the_node` |
| ✅ | The keys of a reply expire at their exact second, at the next delivery of any kind or with `forget_expired` (SW-038) | `keys_expire_at_their_exact_second`, `a_client_that_receives_nothing_can_forget_expired_keys`, `a_delivery_for_somebody_else_forgets_expired_keys` |
| ✅ | `Debug` does not show keys, nodes, route or identifiers of a reply | `debug_output_*` |
| 👁 | Secrets are wiped on drop and live on the heap, so moving them does not copy them. No test observes it: that would require reading freed memory, that is, `unsafe` | `secrets.rs` |
| 👁 | The buffers in which header and payload are decrypted are wiped and do not grow | `opener.rs` |
| ⚠️ | The copies that come out of them are not: `LayerInstructions`, `Relay` and `Forward::wire` hold next layers and payload in normal `Box`es. In the node those bytes are already the outgoing frame, still encrypted for the next node, but whoever reads the memory links them to the incoming one. Wiping only `LayerInstructions` would not be enough | `opener.rs`, `sigylowire-core` |
| ⚠️ | Secrets pass through the stack before reaching the heap, and copies of them remain there. An internal probe found them: after `wrap`, the layer secret of the first hop and its ML-KEM randomness; after `open_header`, the layer secret, the MAC key and the replay tag | `secrets.rs`, `key_schedule.rs`, libraries |
| ⚠️ | The key of a SURB passes through the stack when it becomes a `Prk`, in `surb` and in `respond`. Seen by reading: the probe has not been repeated for replies | `builder.rs` |
| ⚠️ | Next node, delay and replay tag are not wiped. Neither is `Route` in the client: whoever reads its memory sees the route | `opener.rs`, `route.rs` |
| 👁 | Zero `unsafe`. `split_at` and `copy_from_slice` remain, which cannot fail: the lengths are constant | `payload.rs`, `opener.rs`, `pending.rs` |

## Limits to know

- **The caller brings the new keys**, one per epoch and before it opens. The opener does not generate them and does not warn if they are missing.
- **The first hop of a SURB is not checked** (SW-047). `respond` sends to whatever node it names: the node that hosts the mailbox MUST first check that it is an L1 mix in the document of that epoch.
- **`wrap` does not look at the clock.** The request keeps the epoch of its SURB, even if clients have switched to the next one in the meantime: sending it then breaks SW-021. If the switch passes before sending, the caller MUST build a new SURB and a new request. This check belongs to the client slice, still to be written.
- **The wait of the mailbox** (SW-048) belongs to the node. `respond` builds the frame at once.
- **A response to the wrong command is not noticed.** `PendingReplies` does not know what was asked. The client MUST compare the command of the response with that of its request, and check that the unused tail of the body is zero (SW-037). Both checks belong to the client slice, still to be written.
- **`expect` comes before sending.** If it refuses the identifier, the request must not leave. Nothing in the types forces this order.
- **A client that receives nothing** must call `forget_expired`, otherwise expired keys stay in memory.
- **A mailbox and a gateway that collude can mark replies**, by discarding or holding them, and find the connection that reads a slot. This is limit L11 of the RFC: nothing in this crate stops it. Nor does anything here stop them from correlating times without touching a frame (L12).
- **The epoch marks responses near its switch.** A response keeps the epoch of its request, and every mix reads it: for some minutes around the switch a mix can tell some responses from requests. This is limit L13 of the RFC, without a countermeasure in v0.1.
- **An altered payload is discovered only at the last node.** For a request it is the edge, for a response the client: mixes and gateway pass it on without noticing, and the lost frame remains the one-bit signal described in §6.3.
- **The next node is not checked.** The opener does not know the topology. A hostile sender can name an unknown node, the same node or one of the wrong layer. Whoever forwards MUST check it, before opening a link.
- **`Route` does not know the operators.** It guarantees different nodes, not different operators (SW-010, SW-013), nor that every node is in the right layer. That is up to whoever chooses the route.
- **Public keys do not carry the epoch.** If the client uses those of another epoch, the frame is silently discarded at the first node.
- **The filler is not authenticated** (SW-035). `sigylowire-core` rewrites it at every hop: `a_mark_in_the_filler_passes_and_does_not_come_out`, *crypto*.

## Dependencies

| Crate | Why |
|---|---|
| `sigylowire-core` | frame, epochs, tags and the port `FrameOpener` |
| `rand_core` 0.10 | only the trait `CryptoRng`: the caller provides the generator |
| `subtle` 2.6 | comparison of the zeros without conditional jumps |
| `thiserror` 2 | typed errors without boilerplate |
| `zeroize` 1.9 | wiping that the compiler cannot remove |
