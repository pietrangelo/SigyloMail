# Audit checklist: `sigylowire-mix`

Reference: [RFC 0001](../../rfcs/0001-sigylowire-v0.1.md), §6.2, §6.3 and §6.7. This is an internal review: tests and code were written by different agents, both internal to the project. **It is not an independent audit.**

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
| ✅ | Every sending encapsulates again for every node. Two sendings of the same request have only prefix and destination in common (SW-033) | `a_frame_takes_four_draws_from_the_edge_back_to_the_first_mix`; *crypto*, `two_sendings_of_a_request_share_nothing_but_prefix_and_destination` |
| ✅ | After the next layers the header field contains only zeros, before `sigylowire-core` writes the filler | `a_relay_holds_only_zeros_after_the_next_layers` |
| ✅ | A route does not repeat a node and does not exceed 600,000 ms in total | `a_node_cannot_appear_twice`, `delays_may_add_up_to_the_maximum_and_no_further` |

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
| 👁 | The 16 zeros are compared with `subtle`. That all of them and only they count is verified by a test, the timing is not | `the_edge_refuses_a_payload_that_does_not_open_with_zeros` |
| ⚠️ | Timing reveals at which step the opening stops: epoch without a key, forged MAC, altered payload. As in `sigylowire-core`, the network receives no answers, but whoever observes the machine can tell them apart | `opener.rs` |

## Keys and memory

| | Point | Where |
|---|---|---|
| ✅ | Forgetting an epoch destroys its key at once, and that epoch does not accept another one (SW-022) | `forgetting_an_epoch_drops_its_key_and_no_other`, `a_forgotten_epoch_never_gets_a_key_again` |
| ✅ | An epoch has a single key: the second is refused and the first stays | `an_epoch_takes_a_single_key` |
| ✅ | A running node receives the key of the next epoch and still refuses the replays of the current one (SW-022) | *crypto*, `a_key_installed_while_running_opens_the_next_epoch`, `a_key_for_a_closed_epoch_is_refused_through_the_node` |
| ✅ | `Debug` does not show keys, nodes or route | `debug_output_*` |
| 👁 | Secrets are wiped on drop and live on the heap, so moving them does not copy them. No test observes it: that would require reading freed memory, that is, `unsafe` | `secrets.rs` |
| 👁 | The buffers in which header and payload are decrypted are wiped and do not grow | `opener.rs` |
| ⚠️ | The copies that come out of them are not: `LayerInstructions`, `Relay` and `Forward::wire` hold next layers and payload in normal `Box`es. In the node those bytes are already the outgoing frame, still encrypted for the next node, but whoever reads the memory links them to the incoming one. Wiping only `LayerInstructions` would not be enough | `opener.rs`, `sigylowire-core` |
| ⚠️ | Secrets pass through the stack before reaching the heap, and copies of them remain there. An internal probe found them: after `wrap`, the layer secret of the first hop and its ML-KEM randomness; after `open_header`, the layer secret, the MAC key and the replay tag | `secrets.rs`, `key_schedule.rs`, libraries |
| ⚠️ | Next node, delay and replay tag are not wiped. Neither is `Route` in the client: whoever reads its memory sees the route | `opener.rs`, `route.rs` |
| 👁 | Zero `unsafe`. `split_at` and `copy_from_slice` remain, which cannot fail: the lengths are constant | `opener.rs`, `builder.rs` |

## Limits to know

- **The caller brings the new keys**, one per epoch and before it opens. The opener does not generate them and does not warn if they are missing.
- **There is only the route of a request.** SURBs and delivery to the client are missing: command `0x03` is refused in every position.
- **An altered payload is discovered only at the last node.** The mixes forward it without noticing, and the lost frame remains the one-bit signal described in §6.3.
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
