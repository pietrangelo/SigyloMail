# Audit checklist: `sigylowire-crypto`

Reference: [RFC 0001](../../rfcs/0001-sigylowire-v0.1.md), §6.2, §6.3, §6.5, §7.2 and §13, and [RFC 0003](../../rfcs/0003-e2e-session.md) for the end-to-end session. This is an internal review: tests and code were written by different agents, both internal to the project. **It is not an independent audit.**

No primitive is written here. The composition is ours, though, and of the cryptographic libraries used, only `chacha20` has a known audit, from 2020 and on an earlier version. **Before any real use, a review by an external cryptographer is needed, on this crate and on the libraries, starting with `x-wing`, `ml-kem` and `lioness-rs`.**

Legend: ✅ verified by a test or by the compiler · 👁 checked by reading the code · ⚠️ open limit

## Primitives

| | Point | Where |
|---|---|---|
| ✅ | X-Wing reproduces the three official vectors of draft 11, in encapsulation and decapsulation (SW-100) | `encapsulation_reproduces_…`, `decapsulation_reproduces_the_official_vectors_of_draft_11` |
| ✅ | HKDF-Expand, SHA-256, ChaCha20 and HMAC reproduce the vectors of RFC 5869, FIPS 180-4, RFC 8439 and RFC 4231 | `tests/primitives.rs` |
| ✅ | HKDF-Extract matches the HMAC that defines it. The vectors of RFC 5869 have no 32-byte secrets and do not fit through the port | `extraction_is_the_hmac_that_rfc_5869_defines` |
| ✅ | LIONESS matches a second composition, which reproduces the published 512-byte vector, and the one in Python on a whole payload | `the_payload_cipher_agrees_with_a_composition_that_passes_the_published_vector` |
| ✅ | X25519 reproduces the vectors of RFC 7748 and agrees with 85 cases of Wycheproof | `x25519_*`, in `tests/session_primitives.rs` |
| ✅ | ML-KEM-1024 reproduces vectors of NIST ACVP (key generation, encapsulation, decapsulation, key check) and of Wycheproof | `ml_kem_*`, `the_modulus_check_agrees_with_nist_and_wycheproof` |
| ⚠️ | Vectors check results, not the code. `ml-kem` **has never been audited**, and here it is used directly, without X-Wing around it | |
| ⚠️ | For LIONESS with ChaCha20 and BLAKE2b there is no published vector of 11,576 bytes | `payload.rs` |

## Use of the primitives

| | Point | Where |
|---|---|---|
| ✅ | Both halves of the ciphertext count: changing only ML-KEM or only X25519 changes the secret (D13) | `changing_only_one_half_of_the_ciphertext_changes_the_secret`, `halves_of_two_ciphertexts_do_not_combine` |
| ✅ | A low-order X25519 share is refused, even if the frame's MAC is right (SW-046) | `an_x25519_share_that_contributes_nothing_is_refused`, `a_header_built_on_a_share_that_contributes_nothing_is_refused` |
| ✅ | A public key with a non-canonical ML-KEM half is refused. The X25519 half is not judged | `a_public_key_that_is_not_canonical_is_refused` |
| ✅ | If the MAC is forged, the header stays encrypted. All 256 bits of the MAC count | `a_forged_header_is_refused_and_left_encrypted` |
| 👁 | The MAC is verified with `verify` of `hmac`, which compares in constant time, before decrypting | `header.rs` |
| ✅ | One changed bit in the payload makes the whole content random (SW-036) | `one_flipped_bit_makes_the_whole_payload_random` |
| ✅ | SURB, response frame, every hop, DELIVER payload and its opening match those of a Python implementation written from the RFC | `tests/reply_vector.rs` |
| ✅ | A request and its response cross eight nodes with this suite, also in the two worst cases of §5.1 | `a_request_crosses_the_network_and_its_response_comes_back`, `the_two_worst_round_trips_of_the_specification_succeed` |
| ✅ | A request sent again with its own SURB shares only prefix and destination with the first, at all eight hops. The first mixes accept both, and both responses open (SW-033, SW-088) | `a_request_sent_again_with_its_own_surb_shares_nothing_with_the_first` |
| ✅ | A request and its response travel in the epoch of the SURB, also when the request leaves after clients have switched to the next epoch (SW-047, and the half of SW-021 on the epoch of the SURB). Sending that late still breaks the other half of SW-021, the use of `E_send(t)`: nothing here prevents it | `a_request_and_its_response_travel_in_the_epoch_of_the_reply_block`, `a_request_that_leaves_after_the_switch_keeps_the_epoch_of_its_reply_block` |
| ✅ | A client cannot clone a `Request` to send it twice: it has no `Clone` (SW-038) | `compile_fail` example of `Request`, in `sigylowire-core` |
| ⚠️ | A client that copies a request through its bytes gets a single reply, and the two reply frames share their header. The types do not prevent it | `a_request_copied_through_its_bytes_gets_one_reply_and_links_the_two` |
| ✅ | The refusal of a malformed request crosses the way back. For the client it is a lost response: nothing comes out and the keys are gone (SW-037, SW-038) | `malformed_request_is_refused_with_op_zero` |
| ✅ | A payload changed by any node of the way back, gateway included, does not open at the client | `a_mark_in_the_payload_is_seen_only_by_the_client`, `a_payload_changed_by_the_gateway_does_not_open` |
| 👁 | Every error of `hkdf` and `lioness-rs` becomes `SuiteFailure`: no key of zeros and no unencrypted payload | `kdf.rs`, `payload.rs` |

## End-to-end session

The state machine is in `sigylomail-client`, with [its own checklist](../sigylomail-client/AUDIT.md). Here are only its four ports, for `ClientSuite`. **The ratchet they serve is ours and has not been audited.**

| | Point | Where |
|---|---|---|
| ✅ | Labels, order and lengths of every derivation are those of RFC 0003, §3 to §5, checked against a second writing in the tests and against an implementation in Python | `*_as_the_text_says`, `tests/session_vectors.rs` |
| ✅ | An X25519 result of 32 zero bytes is refused: the 31 cases of Wycheproof (SW-111) | `x25519_agrees_with_wycheproof_and_refuses_every_zero_result` |
| ✅ | No ML-KEM key encapsulates without the modulus check of FIPS 203, done by `EncapsulationKey::new` (SW-110, SW-123) | `the_modulus_check_agrees_with_nist_and_wycheproof` |
| ✅ | An altered ML-KEM ciphertext gives another secret and no error (trap D10) | `an_altered_kem_ciphertext_gives_another_secret_and_no_error` |
| ✅ | The whole tag counts, and it covers handshake, header and ciphertext (SW-117) | `the_whole_tag_counts`, `the_tag_covers_the_handshake_the_header_and_the_ciphertext` |
| 👁 | The tag is verified with `verify` of `hmac`, which compares in constant time, before decrypting | `session/cipher.rs` |
| 👁 | Every error of `hkdf` and `chacha20` becomes `SuiteFailure`: no key of zeros and no text in clear | `session/schedule.rs`, `session/cipher.rs` |

## Invitation

The rules are in `sigylomail-client`. Here is only the port `InvitationSchedule`, for `ClientSuite`.

| | Point | Where |
|---|---|---|
| ✅ | Labels, order and lengths of the digests and derivations are those of RFC 0001, §7.2, checked against an implementation in Python written from the text | `tests/invitation_vectors.rs` |
| ✅ | The checksum of a card depends on the `auth_hash` of its invitation (SW-141) | `a_card_does_not_pass_for_another_invitation` |
| ✅ | With real cryptography, in both modes, an invitation leads both sides to the same session and the same safety code | `an_invitation_leads_both_sides_to_the_same_session_in_both_modes` |
| ✅ | In person, whoever has only the code opens no session, not even with the public keys of the card (SW-141) | `in_person_whoever_has_only_the_code_opens_no_session` |
| 👁 | An error of `hkdf` becomes `SuiteFailure`: no safety code from bytes that were not derived | `invitation.rs` |

## Memory

| | Point | Where |
|---|---|---|
| ✅ | `Debug` does not show keys, not even public ones | `debug_output_never_shows_a_key` |
| 👁 | The private key is a 32-byte seed on the heap, which `x-wing` wipes on drop. It can be neither copied nor read back | `kem.rs` |
| 👁 | The states of hash, HMAC and ChaCha20 and the subkeys of LIONESS are wiped thanks to the `zeroize` features. `sha3` and `shake` are in the manifest only to enable them inside `x-wing` and `ml-kem` | `Cargo.toml` |
| ⚠️ | `NodePrivateKey::from_seed` leaves a copy of the seed on the stack: an internal probe confirmed it. The same goes for `generate`. To avoid it, `x-wing` would have to build the key directly on the heap | `kem.rs` |
| ⚠️ | The same probe found on the stack, after `wrap`, the layer secret of the first hop and its ML-KEM randomness; after `open_header`, the layer secret, the MAC key and the replay tag | libraries, `lib.rs` |
| ⚠️ | `x-wing` 0.1.1 does not wipe the expanded ML-KEM seed (64 bytes), the temporary copy of the X25519 key or the ML-KEM secret before the combiner | library |
| ⚠️ | `ml-kem` 0.3.7 wipes the private key, but not the decrypted message, the derived randomness, the rejection secret or the intermediate polynomials, including `s` before the transform | library |
| ⚠️ | `hkdf` 0.13 does not wipe the output blocks, that is, pieces of key. `hmac` 0.13 does not wipe the key extended to the block | library |
| ⚠️ | `lioness-rs` 0.2.0 wipes subkeys and round keys. Temporary copies made by the constructor and by the compiler remain possible | library |
| ⚠️ | `ClientSuite` leaves copies on the stack too: `x25519-dalek` and `ml-kem` take private key and seed by value, `encapsulate` does not wipe its randomness, and the secrets that come out are moved before they reach the heap | `session/` |

No test observes the wiping: that would require reading freed memory, that is, `unsafe`. The ⚠️ points come from reading the code of the versions in `Cargo.lock`.

## Timing

| | Point | Where |
|---|---|---|
| ⚠️ | Constant time **has not been measured**, neither here nor on the compiled code of the libraries. We rely on how they are written | |
| ⚠️ | A low-order X25519 share is discarded 7 to 9 µs earlier than a forged MAC, because the node does not derive the keys. Whoever sends it already knows they chose it: the difference does not depend on a secret | `kem.rs` |
| ⚠️ | Every decapsulation expands the key from the seed again: `x-wing` keeps only that. It is about 42% of its time, spent on every frame, even a forged one, and it puts the intermediates listed above back in memory every time | `kem.rs` |
| ⚠️ | The operations of the session have not been measured either, neither for constant time nor for speed. An X25519 result of zeros is refused before the KEM and the derivations: whoever sends that key already knows it | `session/agreement.rs` |
| 👁 | `open_header` plus `open_payload` take about **0.2 ms per frame**: from 196 to 231 µs depending on the position, average of 5,000 openings | `tests/timing.rs` |

There is only one measurement, on **a single machine**, a virtual one (Intel Xeon at 2.30 GHz, one thread, `--release`, rustc 1.100.1). It indicates the order of magnitude, not the performance of a node: network, anti-replay filter and filler are missing. To repeat it:

```sh
cargo test --release -p sigylowire-crypto --test timing -- --ignored --nocapture
```

## Limits to know

- **The cryptography is that of the layers of requests and responses, of the invitation and of the end-to-end session.** Signatures, credentials and the encryption of the blobs are not there.
- **X-Wing is still a draft.** If the final version changes, the suite changes, and with it the format.
- **A library that fails stops the operation** with `SuiteFailure`, without saying which one. That the operation stops is verified with a fake suite in `sigylowire-mix`. With the real libraries, a test makes HKDF fail (`an_expansion_beyond_the_limit_of_hkdf_is_a_failure`), but not `lioness-rs`: there the error conversion has only been read.
- **The random generator is trusted.** The caller provides it: if it repeats itself, the secrets of two frames coincide.
- **Whoever calls `from_seed`** owns the seed and must wipe it.

## Dependencies

| Crate | Why | Audit |
|---|---|---|
| `x-wing` 0.1 (with `ml-kem` 0.3) | hybrid KEM, draft 11 | none known |
| `lioness-rs` 0.2 | wide-block cipher | none known |
| `blake2` 0.11 | keyed hash inside LIONESS | none known |
| `chacha20` 0.10 | header, session, LIONESS | NCC Group, 2020, earlier version: stated by the README |
| `ml-kem` 0.3.7 | ML-KEM-1024 of the session | **never audited**, as its README states |
| `x25519-dalek` 3.0 | X25519 of the session | none known of this version |
| `hmac` 0.13, `hkdf` 0.13, `sha2` 0.11 | header, session, derivation, fingerprints | none known |
| `sha3` 0.12, `shake` 0.1 | used by `x-wing` and `ml-kem`; in the manifest only to enable `zeroize` | none known |
| `rand_core`, `thiserror`, `zeroize` | generator trait, errors, wiping | |
