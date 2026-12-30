# Traps

Forms that look correct and weaken the protocol. Every entry has the test that makes it impossible to reintroduce. The IDs are stable: they are not reused and not renumbered.

## Metadata

| ID | Looks right | What it reveals | Do this | Test |
|---|---|---|---|---|
| M01 | reading random slots as dummy reads | a slot never written is recognisable | fill part of the dummy slots yourself, via the mixnet | the mailbox sees the same distribution of outcomes |
| M02 | reading more when mail is expected | the rate follows the user's life | fixed number of FETCHes per epoch | same number with zero and with many messages |
| M03 | several slots in a single FETCH | the slots belong to the same client | one slot per request | the request type contains a single slot |
| M04 | ACK_DELETE only on real flows, or also after an empty read | which flows are dummy; after an empty read it deletes a `Blob` that arrived and was never read | after every opened `Blob`, on real and dummy flows, to both replicas (SW-061) | same deletions for real and dummy flows; empty FETCH, then DEPOSIT: the `Blob` stays |
| M05 | distinct network errors | the cause of the refusal | a single observable outcome | every cause produces the same response |
| M06 | retransmitting the same bytes | the two sends are linkable | new layers at every send | two sends of the same message differ |
| M07 | envelope header in the clear in the `Blob` | the slots of a conversation | second AEAD layer with a key derived from the slot | no byte of the envelope visible in the `Blob` |
| M08 | as many fragments as needed | the size of the message | fixed size classes | messages of the same class, same number of frames |
| M09 | putting the slot in the routing header | a tagged packet loses its body but arrives with the slot readable | slot in the payload protected by the wide-block cipher | bit-flip in the body at the first hop, the last one does not recover the slot |
| M10 | accepting any credential issuance key | one key per user makes the user traceable | a single key per day for the whole network, published in the epoch document (SW-090) | key absent from the document, credential refused |
| M11 | deleting immediately on receipt of ACK_DELETE | whoever wrote the slot reads it again and sees at what time the contact collected it | effect at midnight UTC (SW-062) | FETCH after ACK_DELETE: OK until midnight, then MISS |
| M12 | going through the gateway of the operator that hosts the mailbox | a single operator sees IP, slots and times | different operators, otherwise the request waits (SW-013) | over many random routes, never the same operator |
| M13 | regenerating only the freshly freed filler of the header | two colluding mixes pass each other a mark through an honest node | rewrite all the filler at every hop (SW-035) | mark in every byte of the filler, absent on output |
| M14 | excluding the gateway's operator from the choice of mixes | the mailbox sees which operator never appears and derives the gateway from it | uniform choice among triples of different operators, without looking at gateway and mailbox (SW-010) | the gateway's operator appears among the mixes with the expected frequency |
| M15 | ACK_DELETE only if the session accepts the envelope | the mailbox recognises duplicates and forks from the missing deletions | ACK_DELETE after the opening of the blob layer, whatever the session answers (SW-124) | same deletions for a good, a duplicate and a diverged envelope |
| M16 | sending ACK_DELETE while its slot can still be written | a contact who withholds one replica deposits it later, and sees after midnight whether the ACK_DELETE had already come | count the delay from the start of `slot_day + 2` at the earliest (SW-061) | one replica withheld: no ACK_DELETE before that day |
| M17 | reading a slot again when the response to its last read is lost, waiting for that response before the next read, or pausing the closing reads on a warning about one gateway | a gateway that discards responses sees at a colluding mailbox which connection it hit, on empty slots too | one closing FETCH for each replica, never repeated, through different gateways, at instants that do not depend on the responses; a pause only when both gateways have a loss warning (SW-089) | every MISS replaced by a lost response: same FETCHes, same instants, unless both gateways have a loss warning; one gateway warned: also the same gateways |

## Degradation and replay

| ID | Looks right | What happens | Do this | Test |
|---|---|---|---|---|
| D01 | recording the tag before verifying the MAC | anyone poisons the filter | authenticate, then record | a forged frame does not block the real one |
| D02 | `contains` and then `insert` | two copies pass together | a single atomic operation | N threads, same tag, only one accepted |
| D03 | filter in memory only | the restart reopens replay | persist the set, or save the highest epoch ever opened before its first frame and on restart accept only epochs later than it and than all those open by the clock; if that number is missing or unreadable, new keys (SW-042) | replay after restart refused |
| D04 | negotiating the version | downgrade and recognisable groups of users | one version per epoch, bound to the key derivation | altered version refused |
| D05 | accepting the epoch received from the server | tracking or replay | epoch document equal for everyone, signed by several authorities, monotonic (SW-024, SW-025) | an earlier epoch and a document with insufficient signatures are refused |
| D06 | sending and then saving the ratchet | a crash loses the position, or puts another blob in the same slot | save state and blob together, and let the envelope out only afterwards (SW-118) | crash at every step, no envelope outside before the save |
| D07 | header MAC as protection of the body | a mix tags the packet | wide-block cipher, verification at the last hop | bit-flip in the body refused at delivery |
| D08 | falling back to X25519 alone if the PQ key is missing | the attacker removes it and gets the classical one | fail | PQ prekey absent or altered, no session |
| D09 | PQ only in the handshake | traffic recorded today, ratchet read tomorrow | KEM secret in the root of every even step (SW-113) | changing only the KEM secret of a step changes all the later keys |
| D10 | treating a successful `decapsulate` as proof of authenticity | ML-KEM does not signal an altered ciphertext: it returns another secret | wait for the verification of the MAC or the AEAD | altered ciphertext, error from the AEAD and no effect on the state |
| D11 | restoring the ratchet from a backup and continuing | two copies of the state encrypt different messages with the same keys | `fresh` tied to randomness and plaintext (SW-115), no session state in the backup, new session after a restore (SW-075) | two copies of the same state, repeated randomness too: no key pair for two plaintexts |
| D12 | leaving slot and epoch out of the authenticated data | a `Blob` is valid in another mailbox or epoch too | bind them to the associated data of the AEAD | context changed, AEAD error even with an empty filter |
| D13 | mixnet layers with X25519 only | whoever records today reads the social graph tomorrow | hybrid KEM in every layer | the key of every layer changes if the ML-KEM secret changes |
| D14 | after a restart without history, trusting the clock to know which epochs are already open | with the clock a few seconds behind, a used epoch looks new and the replay passes | save the highest epoch ever opened before its first frame and on restart follow D03 (SW-042) | restart with the clock set back, replay refused |
| D15 | safety code computed over the identity keys only | whoever has `inv` and breaks X25519 replies first with the replier's own identity key, and the codes match | derive it from the `transcript_hash` of the handshake (SW-133) | replier replaced with the same identity key, different code |
| D16 | reopening a contact after a restore through the existing flow | a block found there could come from whoever stole the backup, and after a RESEED the restored roots no longer match | new out-of-band invitation, old confirmation not inherited (SW-135) | after acceptance, no read of the old flows and nothing accepted from the old session |
| D17 | taking the first day of the flows from the slot of the reply | whoever has `inv` redeposits it on another day: different roots, equal safety codes | compute it from the expiry day of the invitation (SW-137) | reply redeposited on another day, same roots |
| D18 | reply card with only the fingerprint of the replier's keys | whoever has `inv` and breaks X25519 computes the private keys from the reply and completes the handshake with the same public keys | also a secret `conf`, mixed into the handshake (SW-140, SW-141) | X25519 private keys known, `conf` unknown: reply refused |
| D19 | reporting recovery from the day the step was completed | whoever copied the older `ek` seed still reads that step: the client says "recovered" too early | count from the day the KEM material was generated (SW-129) | recovery day equal to the generation day, for both roles |
| D20 | sending the RESEED inside a compromised step | whoever copied the state reads the new secret, and keeps following the flow | count on a RESEED only if sent in a step already recovered (RFC 0003, §11) | copy of the state: RESEED in a compromised step followed, in a recovered one not |
| D21 | expecting every fork of a session to be noticed | inside an open sending chain the two copies have the same digest: real messages become duplicates, in silence | look at the missing confirmations too; "diverged" comes only with a new step (RFC 0003, §10) | two copies in the same chain: duplicates without notice; after a new step: notice |

## Availability

| ID | Looks right | What happens | Do this | Test |
|---|---|---|---|---|
| A01 | `Vec::with_capacity(received_len)` | memory decided by the attacker | fixed-size arrays | a maximum length does not allocate |
| A02 | evicting old tags when the filter is full | replay reopened | capacity per epoch, then explicit refusal | full filter, the known tag stays refused |
| A03 | Bloom filter alone | legitimate messages lost silently | exact set with a capacity | no new tag refused below capacity |
| A04 | deposit open to anyone who knows the slot | slot saturated | write proof verified by the node | deposit without proof refused |
| A05 | following any ratchet skip | a huge index imposes millions of derivations | limit on the positions of a step, checked before deriving (SW-116) | position 2000: refusal with zero derivations |
| A06 | stopping the client when a hash of the epoch document does not match | a single lying mailbox shuts down whoever it wants | stop only with two different and valid documents for the same epoch (SW-063) | false hash from one mailbox: warning, sending rate unchanged |
| A07 | giving initial credit to every new connection | whoever reconnects exceeds the rate limit | zero credit, accrued over time (SW-092) | many reconnections do not send more than one stable connection |
| A08 | refusing to send at the cap of a step until the peer replies | after a long loss in one direction both are at the cap and wait forever | deposit the last envelope again every day, and answer a peer that is at the cap or repeats itself (SW-119, SW-124) | both at the cap, link healed: the session goes on |

## Rust

| ID | Looks right | What happens | Do this | Test |
|---|---|---|---|---|
| R01 | test RNG behind a feature | feature unification enables it in production | separate test crate | `cargo tree -e normal` does not contain it |
| R02 | `panic = "abort"` | the keys are not wiped | `unwind` | check of the profile in the manifest |
| R03 | `#[derive(Debug)]` on a struct with keys | secrets in the logs | manual redacted `Debug` | the output does not contain the bytes |
| R04 | lock held across `.await` | the node stalls | synchronous domain, lock released first | `await_holding_lock` lint; for tokio guards, which it does not see, `await-holding-invalid-types = ["tokio::sync::MutexGuard"]` in `clippy.toml` |
| R05 | cancelling a future after the tag has been recorded | the frame is lost silently | complete the forwarding in a task that is not cancelled | interruption at every `.await`, no frame forwarded twice |
| R06 | `Zeroizing<Vec<u8>>` that grows | reallocation leaves the secret in the freed block | fixed-size array | a test allocator does not find the secret in the freed blocks |

## Adding an entry

Only if the problem has been reproduced or follows from a choice of the specification. Use the next free ID in the section, write the test in the same change and cite the ID in the comment of the test.
