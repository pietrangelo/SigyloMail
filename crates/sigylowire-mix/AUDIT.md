# Checklist di audit: `sigylowire-mix`

Riferimento: [RFC 0001](../../rfcs/0001-sigylowire-v0.1.md), §6.2, §6.3 e §6.7. È una revisione interna: test e codice sono stati scritti da agenti diversi, entrambi interni al progetto. **Non è un audit indipendente.**

La composizione degli strati è nostra. Segue Outfox con tre differenze (Q1 in §16 della RFC) e nessuno ha verificato che la sua prova valga ancora. **Prima di un uso reale serve la revisione di un crittografo esterno.**

Legenda: ✅ verificato da un test o dal compilatore · 👁 controllato leggendo il codice · ⚠️ limite aperto

I test senza percorso stanno in `src/`, accanto al codice o in `application/tests.rs`, e usano una suite finta. Quelli segnati *crypto* stanno in `sigylowire-crypto/tests/` e usano la crittografia vera.

## Formato e derivazione

| | Punto | Dove |
|---|---|---|
| ✅ | Etichette, contesto e lunghezze delle chiavi sono quelli del §6.2, sia nel nodo sia nel mittente | `a_node_derives_its_keys_as_in_the_specification`, `the_sender_derives_the_keys_of_every_node` |
| ✅ | Il frame intero coincide con quello di un'implementazione Python scritta dalla RFC, costruito e aperto ai quattro hop | *crypto*, `frame_vector.rs` |
| ✅ | Uno strato si apre solo per il suo nodo, la sua posizione e la sua epoca, anche con la stessa chiave privata | `a_layer_opens_only_for_its_node_position_and_epoch` |
| ✅ | Il MAC copre prefisso, ciphertext, routing e tutti gli strati successivi | `every_layer_seals_the_routing_and_all_the_layers_after_it` |
| ✅ | Ogni invio incapsula di nuovo per ogni nodo. Due invii della stessa richiesta hanno in comune solo prefisso e destinazione (SW-033) | `a_frame_takes_four_draws_from_the_edge_back_to_the_first_mix`; *crypto*, `two_sendings_of_a_request_share_nothing_but_prefix_and_destination` |
| ✅ | Dopo gli strati successivi il campo header contiene solo zeri, prima che `sigylowire-core` scriva il riempimento | `a_relay_holds_only_zeros_after_the_next_layers` |
| ✅ | Un percorso non ripete un nodo e non supera 600.000 ms in tutto | `a_node_cannot_appear_twice`, `delays_may_add_up_to_the_maximum_and_no_further` |

## Ordine ed errori

| | Punto | Dove |
|---|---|---|
| ✅ | Se il MAC è falso, il nodo non decifra nulla e non registra il tag. Il frame vero passa ancora (SW-034, SW-040) | `a_forged_mac_stops_the_node_before_anything_else`; *crypto*, `a_change_in_any_authenticated_byte_is_refused_and_burns_nothing` |
| ✅ | Il payload si decifra solo dopo il controllo anti-replay | `the_payload_is_not_touched_before_the_replay_check` |
| ✅ | Un routing non valido in un header autentico è rifiutato prima di registrare il tag (SW-044, SW-045) | `forbidden_instructions_are_refused_before_their_tag_is_registered`; *crypto*, `an_authentic_header_with_forbidden_instructions_is_refused` |
| ✅ | La riuscita del KEM non vale come autenticazione | `a_wrong_secret_is_caught_by_the_mac` |
| ✅ | Senza la chiave dell'epoca il nodo non esegue alcuna decapsulazione | `an_epoch_without_a_key_costs_no_decapsulation` |
| ✅ | Ogni rifiuto restituisce `AuthenticationFailed`, senza causa: è l'unico errore che il tipo permette | `opener.rs` |
| ✅ | Se la suite fallisce non esce nulla: nessun frame dal mittente, nessuna istruzione o azione dal nodo. Una chiave non derivata non diventa mai una chiave di zeri | `no_frame_leaves_if_a_key_was_not_derived`, `no_frame_leaves_if_a_payload_layer_was_not_added`, `a_node_that_cannot_derive_a_key_refuses_the_header`, `a_node_that_cannot_decrypt_the_payload_does_nothing_with_it` |
| 👁 | I 16 zeri si confrontano con `subtle`. Che contino tutti e solo loro è verificato da un test, il tempo no | `the_edge_refuses_a_payload_that_does_not_open_with_zeros` |
| ⚠️ | Il tempo rivela a che passo si ferma l'apertura: epoca senza chiave, MAC falso, payload alterato. Come in `sigylowire-core`, la rete non riceve risposte, ma chi osserva la macchina può distinguerli | `opener.rs` |

## Chiavi e memoria

| | Punto | Dove |
|---|---|---|
| ✅ | Dimenticare un'epoca distrugge subito la sua chiave, e quell'epoca non ne accetta un'altra (SW-022) | `forgetting_an_epoch_drops_its_key_and_no_other`, `a_forgotten_epoch_never_gets_a_key_again` |
| ✅ | Un'epoca ha una sola chiave: la seconda è rifiutata e la prima resta | `an_epoch_takes_a_single_key` |
| ✅ | Un nodo in funzione riceve la chiave della prossima epoca e rifiuta ancora i replay di quella in corso (SW-022) | *crypto*, `a_key_installed_while_running_opens_the_next_epoch`, `a_key_for_a_closed_epoch_is_refused_through_the_node` |
| ✅ | `Debug` non mostra chiavi, nodi o percorso | `debug_output_*` |
| 👁 | I segreti si azzerano alla distruzione e stanno sullo heap, così spostarli non li copia. Nessun test lo osserva: servirebbe leggere memoria liberata, cioè `unsafe` | `secrets.rs` |
| 👁 | I buffer in cui header e payload si decifrano si azzerano e non crescono | `opener.rs` |
| ⚠️ | Le copie che ne escono no: `LayerInstructions`, `Relay` e `Forward::wire` tengono strati successivi e payload in `Box` normali. Nel nodo quei byte sono già il frame in uscita, ancora cifrato per il nodo successivo, ma chi legge la memoria li collega a quello in entrata. Azzerare solo `LayerInstructions` non basterebbe | `opener.rs`, `sigylowire-core` |
| ⚠️ | I segreti passano per lo stack prima di arrivare allo heap, e lì ne restano copie. Una sonda interna le ha trovate: dopo `wrap`, il segreto dello strato del primo hop e la sua casualità ML-KEM; dopo `open_header`, il segreto dello strato, la chiave del MAC e il tag di replay | `secrets.rs`, `key_schedule.rs`, librerie |
| ⚠️ | Nodo successivo, ritardo e tag di replay non si azzerano. Nemmeno `Route` nel client: chi legge la sua memoria vede il percorso | `opener.rs`, `route.rs` |
| 👁 | Zero `unsafe`. Restano `split_at` e `copy_from_slice`, che non possono fallire: le lunghezze sono costanti | `opener.rs`, `builder.rs` |

## Limiti da sapere

- **Le chiavi nuove le porta chi chiama**, una per epoca e prima che si apra. L'opener non le genera e non avvisa se mancano.
- **C'è solo il percorso di una richiesta.** Mancano i SURB e la consegna al client: il comando `0x03` è rifiutato in ogni posizione.
- **Un payload alterato si scopre solo all'ultimo nodo.** I mix lo inoltrano senza accorgersene, e il frame perso resta il segnale di un bit descritto nel §6.3.
- **Il nodo successivo non è controllato.** L'opener non conosce la topologia. Un mittente ostile può indicare un nodo sconosciuto, lo stesso nodo o uno dello strato sbagliato. Lo DEVE controllare chi inoltra, prima di aprire un collegamento.
- **`Route` non conosce gli operatori.** Garantisce nodi diversi, non operatori diversi (SW-010, SW-013), né che ogni nodo stia nello strato giusto. Spetta a chi sceglie il percorso.
- **Le chiavi pubbliche non portano l'epoca.** Se il client usa quelle di un'altra epoca, il frame è scartato al primo nodo in silenzio.
- **Il riempimento non è autenticato** (SW-035). Lo riscrive `sigylowire-core` a ogni hop: `a_mark_in_the_filler_passes_and_does_not_come_out`, *crypto*.

## Dipendenze

| Crate | Perché |
|---|---|
| `sigylowire-core` | frame, epoche, tag e la porta `FrameOpener` |
| `rand_core` 0.10 | solo il trait `CryptoRng`: il generatore lo fornisce chi chiama |
| `subtle` 2.6 | confronto degli zeri senza salti condizionati |
| `thiserror` 2 | errori tipizzati senza codice ripetitivo |
| `zeroize` 1.9 | azzeramento che il compilatore non può eliminare |
