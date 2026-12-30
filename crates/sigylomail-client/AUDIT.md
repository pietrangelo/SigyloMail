# Audit checklist: `sigylomail-client`

Reference: [RFC 0001](../../rfcs/0001-sigylowire-v0.1.md), §7.2, [RFC 0003](../../rfcs/0003-e2e-session.md) and [RFC 0002](../../rfcs/0002-workspace.md), §6.4. For now this crate holds the invitation, the contact it opens, and the end-to-end session.

**The ratchet is our own. It has not been audited, no published proof covers it, and it is not ready to protect real people. Before any real use it needs a review by an external cryptographer**, starting from the questions in §13 of RFC 0003. This page is an internal review: tests and code were written by different agents, both internal to the project. **It is not an independent audit.**

Legend: ✅ verified by a test or by the compiler · 👁 checked by reading the code · ⚠️ open limit

Tests without a path are in `src/`, next to the code or in the `tests.rs` of `application/session/`, `application/invitation/` and `application/contact/`, and use a fake suite. Those marked *crypto* are in `sigylowire-crypto/tests/` and use real cryptography.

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
| ✅ | Every bit of an invitation and of a card counts. Another length is refused before anything is computed, and of all versions and flags only those of the specification pass (SW-130, SW-139, SW-141, trap A01) | `every_bit_of_an_invitation_matters`, `every_bit_of_a_card_matters_and_a_refused_card_changes_nothing`, `a_code_of_another_length_is_refused_before_any_work`, `of_256_*` |
| ✅ | The days hold at both ends of the calendar, without overflow (SW-130, SW-132) | `expiry.rs`, `an_expiry_day_at_the_ends_of_the_calendar_neither_passes_nor_overflows`, `one_day_outside_the_window_nothing_is_opened_and_nothing_is_verified`, `outside_its_days_an_opened_invitation_is_not_prepared` |
| ✅ | `auth_hash` is computed over the raw bytes, and a block is parsed only if it matches. Every bit of `ra ‖ block` counts, and before the match nothing is drawn (SW-050, SW-130) | `every_bit_of_the_random_and_of_the_block_matters`, `a_malformed_block_is_judged_only_once_it_is_authentic`, `an_auth_hash_that_differs_in_any_bit_is_not_the_one_of_the_block` |
| ✅ | The marker is told by its length and bytes, before any hash, and changes nothing (SW-147, SW-148) | `a_marker_with_another_bit_or_length_is_no_marker`, `the_marker_is_a_notice_and_the_block_is_still_accepted_afterwards` |
| ✅ | A code in person, and its card, come only from the camera. The caller says where a code comes from, and is believed (SW-139) | `an_in_person_invitation_is_taken_only_from_the_camera`, `a_card_that_does_not_come_from_the_camera_is_refused` |
| ✅ | Nobody sees an invitation or a card before it is saved, and a second scan shows the same card. A store that fails, or a corrupt record, never leads to new keys (SW-140) | `an_issued_invitation_is_already_saved_as_it_is`, `an_invitation_or_a_card_that_is_not_saved_is_not_shown`, `a_second_scan_finds_the_same_keys_and_draws_nothing`, `a_store_that_fails_or_a_corrupt_record_never_leads_to_a_new_card`; `compile_fail` examples of `invitation` |
| ✅ | A saved card that is not that of the saved keys, or a remote record with a card, is corrupt (SW-139, SW-140) | `a_saved_card_that_is_not_the_one_of_the_saved_keys_is_corrupt`, `a_remote_record_with_a_card_is_corrupt` |
| ✅ | The same `inv` with other fields does not replace the first invitation, and an answered one is not prepared again (SW-132). After the reply, while the card is saved, another `auth_hash` still conflicts (SW-140) | `a_known_secret_with_any_other_field_changed_conflicts_and_changes_nothing`, `an_answered_invitation_is_never_prepared_again`, `an_answered_secret_with_another_auth_hash_conflicts_while_its_card_is_saved` |
| ⚠️ | After the reply, a code that differs only in mode or expiry day still gets the first card: the record of the card has neither. Once that record is gone nothing is compared, and no card comes out | `replier.rs` |
| ✅ | In person no reply is accepted before the card is saved, nor with other keys than those of the card, nor without `conf` (SW-141, trap D18) | `before_a_card_no_reply_is_accepted_whatever_it_is`, `a_reply_with_other_keys_than_those_of_the_card_is_refused_before_the_handshake`, `a_reply_made_without_the_secret_of_the_card_is_refused` |
| ✅ | The card is checked on the same bytes that open the session: a genuine reply makes no other envelope acceptable (SW-141) | `a_genuine_reply_makes_no_envelope_of_somebody_else_acceptable`; *crypto*, `in_person_whoever_has_only_the_code_opens_no_session` |
| ✅ | Neither `IssuedInvitation` nor `Replier` hands out the secret of the handshake. The port that derives it in person is public, but it takes `inv` and `conf` | `compile_fail` examples of `invitation` |
| ✅ | After the reply, and after a restart, the same card can still be shown until the inviter has written. Its record has neither keys nor `inv`, and a record that is cut, extended or of another kind or version never becomes a new card or a missing one (SW-142) | `an_answered_invitation_shows_the_same_card_until_the_inviter_writes`, `the_card_is_saved_apart_with_only_the_auth_hash_of_its_invitation`, `a_corrupt_saved_card_is_never_replaced_nor_taken_for_a_missing_one` |
| ⚠️ | `ShownCard::import` has no keys to compare: it does not notice changed bits inside `conf`, the digest or `auth_hash`. The encrypted store, still to be written, must authenticate the record | `replier.rs` |
| ⚠️ | When the record of the card goes is up to the store: with the first valid message of the inviter, and in any case at the end of the day after the expiry day. It has `conf`, so it must not enter a backup (SW-142) | `ports.rs` |
| ⚠️ | The `ShownCard` that `commit` returns holds `conf` in memory: the caller must drop it when the record of the card goes (SW-142) | `replier.rs` |
| ⚠️ | On the day after the expiry day `open` and `prepare` answer `OutOfDays`, while the card may be kept through that day: the caller shows it from the saved record, with `ShownCard::import` (SW-130, SW-142) | `replier.rs` |
| ⚠️ | Two `Replier`s loaded from one record give two different replies. A single owner is the responsibility of the store and of whoever calls it, as for sessions (SW-132) | `replier.rs` |
| ✅ | A refused reply, a library that fails or a failed save consume neither the invitation nor the replier (SW-125, SW-132) | `a_reply_with_a_bit_changed_is_refused_and_the_genuine_one_then_accepted`, `a_library_that_fails_costs_neither_the_replier_nor_the_invitation`, `a_session_that_the_inviter_does_not_save_gives_the_invitation_back`, `a_session_that_the_replier_does_not_save_is_answered_again_from_the_store` |
| ✅ | From the second day after the expiry day neither cards nor replies are taken (SW-132) | `an_invitation_that_is_over_takes_neither_cards_nor_replies` |
| ✅ | A different valid card ends the invitation, in either order, and only `pinv` and the expiry day are left to the store. If the save fails, what comes back can only be saved again (SW-141) | `a_different_valid_card_ends_the_invitation_in_either_order`, `a_cancellation_leaves_only_the_secret_of_the_flows_and_the_expiry_day`, `a_cancellation_that_is_not_saved_can_be_committed_until_it_is` |
| ⚠️ | A crash before the cancellation is saved, or a failed `Cancellation` that the caller drops, leaves the invitation in the store: loaded again, its first card is valid until a different one is scanned (SW-141) | `inviter.rs` |
| ✅ | The safety code has the 60 digits of the specification, and a suite that fails gives none (SW-133) | `safety.rs`, `a_suite_that_fails_gives_no_safety_code`; *crypto*, `invitation_vectors.rs` |
| 👁 | `auth_hash`, the digest of a card, whole cards and whole invitations are compared with `subtle`. The checksums are not: they only find reading errors | `values.rs`, `card.rs`, `offered.rs`, `codes.rs` |
| ⚠️ | Nothing deletes the keys when the days end: `is_over` only says that it is time. Deleting them, and keeping them and `conf` out of a backup, is up to the client, still to be written (SW-132, SW-142) | `inviter.rs` |
| ✅ | An invitation gives out a contact, never a bare session: pending if it was remote, on both sides (SW-143) | `the_mode_of_the_invitation_decides_what_both_sides_get`; `compile_fail` examples of `invitation` |
| ⚠️ | The transaction that saves a new contact gets `flow_seed`, but neither `ra` nor `oob_secret`, which the roots of the flows also need (RFC 0001, §7.2). At the inviter it also lacks what SW-138 keeps: `pinv`, the expiry day and the digest of the accepted reply | `contact/ports.rs` |
| ⚠️ | The deletions of SW-138 and SW-142 are up to the store, still to be written | |
| ✅ | The keys of an invitation in memory open a single session: `accept` takes them, a refusal or a failed save gives them back, a `commit` ends them (SW-125) | `an_invitation_consumed_by_a_commit_opens_no_second_session`; `compile_fail` example of `session` |
| 👁 | A `NewAcceptance` dropped without `commit` loses the keys in memory, not the saved ones | `machine.rs` |

## Contact

| | Point | Where |
|---|---|---|
| ✅ | A pending contact has no operation for writing, and nothing gives out its session. Only `confirm` makes it a `Contact` (SW-143) | `compile_fail` examples of `contact`, `a_pending_contact_sends_filler_and_nothing_else` |
| ⚠️ | **`Session::reply` and `Session::accept` are still public.** A caller who uses them directly gets a session without a contact, and so bypasses all of this section | `session/machine.rs` |
| ✅ | The first message is filler in both modes, and the caller has nothing to pass for it (SW-143) | `the_first_message_is_filler`; `compile_fail` example of `invitation` |
| ✅ | Whoever answers a remote invitation with only `inv` gets a contact that writes nothing to them, and another safety code | `whoever_answers_a_remote_invitation_with_only_inv_gets_no_mail`; *crypto*, `remote_whoever_has_only_the_code_gets_a_contact_that_does_not_write` |
| ⚠️ | Nobody can know whether the codes were really compared: `confirm` believes its caller (SW-134) | `contact/machine.rs` |
| ✅ | Mail reaches the user only through the store: neither `receive` nor the `commit` of an accepted reply gives it out (SW-119) | `mail_in_the_first_message_in_person_does_not_come_out_past_the_store`, `confirmed_contacts_write_to_each_other_from_the_start` |
| ⚠️ | **The store removes duplicates.** The domain gives it the `msg_id` of every mail; the double does it, but the real store is still to be written. It must remember the names until the contact is closed, even after the user deletes the mail, so they stay on disk that long (SW-119) | `contact/ports.rs`, `a_mail_sent_again_is_held_and_delivered_once`, `a_name_used_by_what_was_not_mail_does_not_hide_the_mail` |
| ⚠️ | **The store processes the confirmations** of every message, mail and duplicates included, because mail does not come out of the contact. The domain gives it the whole content; the real store is still to be written (SW-119) | `contact/ports.rs`, `the_confirmations_in_every_message_reach_the_store_also_in_a_duplicate` |
| ✅ | A message that a library did not open is told apart from a refused one, changes nothing and opens at the next try. The same goes for the reply to an invitation (SW-061, SW-124) | `a_message_that_a_library_did_not_open_is_not_refused_and_opens_on_retry`, `a_library_that_fails_costs_neither_the_replier_nor_the_invitation` |
| ⚠️ | After such a failure, or a failed save, there must be no ACK_DELETE, and the envelope must be tried again: it is up to the caller, still to be written | `contact/machine.rs`, `invitation/outcome.rs` |
| ✅ | Mail for a pending contact is held. The caller is not told, and the transaction queues the same ACK_DELETEs as for any other message (SW-061, SW-143) | `whatever_a_message_says_a_pending_contact_answers_the_same`, `mail_or_junk_in_the_first_message_is_handled_like_any_other` |
| ✅ | The confirmation delivers what was held, once and in order, after a restart too. It concerns one side only (SW-143) | `a_confirmation_delivers_what_was_held`, `the_confirmation_of_one_side_changes_nothing_on_the_other` |
| ✅ | A pending contact ends with day `expiry day + 15`. Afterwards it can only be closed, and a clock that goes back does not reopen it while the process lives. A message received then takes the contact, and leaves only a closing (SW-144) | `a_pending_contact_ends_with_its_limit_day_on_both_sides`, `after_the_limit_a_pending_contact_can_only_be_closed`, `a_clock_that_goes_back_does_not_reopen_a_contact`; `compile_fail` example of `contact` |
| ⚠️ | The ACK_DELETE of a message received after the limit must be queued only in the transaction of the closing. It is a contract with the caller and the store: no type enforces it (SW-061, SW-144) | `contact/ports.rs`, `a_message_refused_by_a_wrong_clock_can_still_be_received_after_a_crash` |
| ✅ | A closing deletes everything but the ACK_DELETEs, and says whether mail was unread, or that nobody knows, if a message came after the limit. If it is not saved, it can only be committed again (SW-144) | `different_codes_close_the_contact_and_say_whether_mail_was_unread`, `held_mail_is_still_unread_after_other_messages`, `a_message_after_the_limit_closes_the_contact_and_may_have_been_mail`, `a_closing_that_is_not_saved_is_committed_again_until_it_is` |
| ⚠️ | After a restart a closing that was not saved is forgotten: the contact is pending again, and `differs` or `new_day` must be asked again. The days seen by a refused operation are forgotten too, so with a clock that also went back the contact is open. If a late message was the cause and `new_day` closes before it is read again, the answer is `Nothing` instead of `Unknown` | `contact/machine.rs` |
| ⚠️ | `safety_code` takes no day, so it answers after the limit too | `contact/machine.rs` |
| ✅ | Both types of contact say when the peer waits for a message, after a restart too (SW-124, trap A08) | `a_contact_says_when_the_peer_waits_for_a_message` |
| ✅ | What an operation saves is what stays in memory | `after_every_operation_the_store_has_the_contact_that_is_in_memory` |
| ✅ | What is not saved did not happen, and a crash leaves the state before or the state after | `an_operation_that_is_not_saved_did_not_happen`, `an_operation_of_a_confirmed_contact_that_is_not_saved_did_not_happen`, `a_crash_at_any_commit_leaves_the_state_before_or_the_state_after`, `a_crash_while_a_contact_is_born_leaves_all_of_it_or_nothing` |
| ✅ | No changed bit in the head of a saved pending contact makes it a confirmed one, and a limit that no contact can have is refused | `a_pending_record_never_comes_back_confirmed`, `a_limit_that_no_contact_can_have_is_refused`, `a_record_that_is_not_whole_or_not_of_a_contact_is_refused` |
| ⚠️ | Reading a saved contact does not notice a limit moved within the 45 days from `D0`, nor a changed flag of held mail. The encrypted store, still to be written, must authenticate the record | `status.rs` |
| ✅ | A content has one encoding: every byte that must be zero is checked, and nothing is allocated from a length before it is judged (RFC 0001, §9.3) | `every_byte_that_must_be_zero_is_checked`, `every_other_kind_fragment_or_count_is_refused`, `a_length_beyond_the_data_or_in_a_kind_without_data_is_refused` |
| ⚠️ | **Mail in more than one fragment is lost:** it is dropped, and its ACK_DELETE follows. No release before SW-072 and SW-073 | `content.rs` |
| ⚠️ | A pending contact cannot send types `2` and `3` yet, which SW-143 allows. The roots of the flows, the deposits, the marker, the reads and the notices do not exist (SW-145 to SW-148) | |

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
| ✅ | The saved form of a session, a contact, an invitation, a replier or a card comes out only towards the store | `compile_fail` examples of `session`, `contact` and `invitation` |
| ⚠️ | The types do not prevent every copy. The store can read a record as bytes, and `import` is public: reading the same record twice gives a second session, and so a fork. The keys of an invitation also have a public `export`. A single owner is the responsibility of the store and of whoever calls it (SW-128) | `record.rs`, `machine.rs`, `keys.rs` |
| 👁 | A state cannot contradict itself: step, position and keys of our chain come from its last envelope. Whether a reply is due follows from the position of the peer's chain and from our step not being open, both saved | `state.rs` |
| ✅ | Skipped keys and closed steps are bounded in number and in days, and a used key is gone (SW-126, SW-127) | `mod time` |
| ✅ | One state has one saved form. Truncated, extended, unsorted, too long, expired or impossible states are refused | `a_truncated_or_extended_record_is_corrupt`, `saved.rs` |
| ⚠️ | A saved form is not authenticated here, and its reader does no cryptography: it does not notice another key of the right length. The encrypted store, still to be written, must authenticate it | `saved.rs` |
| ⚠️ | A disk image taken back to an earlier moment is not recognised (RFC 0003, §10) | |

## Memory

| | Point | Where |
|---|---|---|
| ✅ | Secrets have no `Clone` and no `==`, and `Debug` does not show them | `debug_output_never_shows_a_secret`, `debug_output_never_shows_a_secret_of_an_invitation`, `debug_output_shows_neither_codes_nor_keys`, `a_content_never_shows_itself`, `debug_output_says_nothing_of_the_contact` and, for every secret type, saved form, key pair, session, contact, content and state of an invitation, the `Lacks` examples of `session`, `invitation` and `contact` |
| 👁 | Secrets live on the heap and are wiped on drop. The buffer of a saved form is measured first, so it never grows (trap R06) | `values.rs`, `codec.rs` |
| 👁 | Every operation works on a copy of the whole state, secrets included, through a trait private to the crate. The copy that loses is wiped. The handshake of the replier gets a copy of its keys in the same way | `values.rs` |
| ⚠️ | Building a secret takes its bytes by value: copies may remain on the stack. The same goes for reading a saved form | `values.rs`, `codec.rs` |
| ⚠️ | No test observes the wiping: that would require reading freed memory, that is, `unsafe` | |

## Limits to know

- **The 7-day notice of SW-129 is not implemented.** The session only exposes the recovery day: showing the notice is up to the client, still to be written.
- **All the limits of RFC 0003, §12, apply.**
- **Constant time has not been measured.**
- **The day and the random generator are trusted.** The caller provides both.
- **`VerifiedBlock::assume_verified` believes its caller.** In this crate only `Replier::reply` calls it, after the checks of SW-130. It is public: anyone else can call it without them.
- **The Quint model that RFC 0003 mentions is not in the repository yet,** and nothing compares it with this code.

## Dependencies

`sigylowire-core`, `rand_core` (only the traits), `subtle`, `thiserror`, `zeroize`. No cryptographic library: the primitives come in through the ports, and their state is in the [checklist of `sigylowire-crypto`](../sigylowire-crypto/AUDIT.md).
