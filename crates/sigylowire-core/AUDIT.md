# Checklist di audit: `sigylowire-core`

Riferimento: [RFC 0001](https://github.com/pietrangelo/SigyloMail/pull/3). È una revisione interna fatta da chi ha scritto il codice, più una revisione avversaria interna. Non è un audit indipendente.

Legenda: ✅ verificato da un test o dal compilatore · 👁 controllato leggendo il codice · ⚠️ limite aperto

## Allocazioni

| | Punto | Dove |
|---|---|---|
| 👁 | Leggere un frame non copia e non alloca: `Frame` prende in prestito il buffer di ricezione | `core/frame.rs` |
| 👁 | Nessuna allocazione dipende da una lunghezza ricevuta: tutte le dimensioni sono costanti | `core/layout.rs` |
| 👁 | I testi in chiaro usano un blocco heap di dimensione fissa, che non cresce e quindi non lascia copie da riallocazione | `core/plaintext.rs` |
| ✅ | La memoria anti-replay ha un tetto per epoca e si libera quando l'epoca chiude | `advancing_the_clock_frees_capacity` |
| ⚠️ | L'insieme dei tag cresce per raddoppi: con milioni di tag la riallocazione ferma il nodo per un attimo. Da misurare prima di decidere se riservare tutto all'avvio | `application/in_memory_replay_guard.rs` |

## Errori e tempi

| | Punto | Dove |
|---|---|---|
| ✅ | Ogni scarto ha lo stesso testo e nessuna causa collegata. La causa si legge solo con `reason()`, per metriche aggregate | `every_discard_cause_looks_the_same_from_outside` |
| ✅ | `Debug` non mostra testi in chiaro, richieste, destinazione o byte del frame. `NodeId` da solo resta stampabile | `debug_output_*` |
| ✅ | Il frame inoltrato lo costruisce il core: destinazione uguale a `next`, riempimento riscritto per intero (SW-035) | `a_forwarded_frame_carries_the_next_layers_and_only_new_filler` |
| ✅ | Nessuna chiave viene usata per frame già esclusi dai campi pubblici | `no_key_is_used_for_another_node_another_link_or_a_closed_epoch` |
| ✅ | Il tag si registra solo dopo l'autenticazione dell'header, e il payload si apre solo dopo la registrazione. Il tipo `Opened` impedisce di saltare il passaggio | `a_flip_in_any_authenticated_bit_…`, `a_copy_with_a_changed_payload_burns_the_tag` |
| 👁 | L'unpadding legge sempre tutto il blocco e confronta con `subtle`. Il tempo reale non è stato misurato | `core/padding.rs` |
| ⚠️ | Il tempo totale di `accept` rivela a che passo si è fermato, perché ogni passo costa di più. Chi osserva il nodo da vicino può distinguere un replay da un falso. Non rispondere mai lo nasconde in rete, non sulla stessa macchina | `application/ingress.rs` |
| ⚠️ | La ricerca del tag non è a tempo costante. I tag derivano da un segreto e l'insieme usa un hash con chiave casuale, quindi non se ne ricava un tag utile | `application/in_memory_replay_guard.rs` |

## Limiti di dimensione

| | Punto | Dove |
|---|---|---|
| ✅ | Ogni lunghezza da 0 a 16.385 diversa da 16.384 viene scartata | `every_length_but_the_exact_one_is_rejected` |
| ✅ | La somma dei campi è uguale al frame, e al massimo due epoche sono aperte: controllato in compilazione | `core/layout.rs` |
| ✅ | Padding: ogni lunghezza da 0 a 6.102 fa andata e ritorno, 6.103 è rifiutata, ogni byte di riempimento non zero è rifiutato | `core/padding.rs` |
| ✅ | Ritardo massimo di 600.000 ms imposto dal tipo `HopDelay` | `a_hop_delay_never_exceeds_the_maximum` |
| ✅ | Le epoche saturano ai due estremi, senza overflow | `the_window_saturates_at_both_ends_of_time` |
| ✅ | Un nodo in funzione riceve la chiave di una nuova epoca e conserva chiavi e tag di quelle ancora aperte. Prima porta avanti l'orologio: la chiave di un'epoca chiusa, anche se arriva in ritardo o dopo un riavvio, non arriva all'opener (SW-022, SW-042) | `a_key_installed_while_running_opens_its_epoch_and_keeps_the_rest`, `a_key_for_a_closed_epoch_never_reaches_the_opener`, `a_late_key_is_judged_by_the_clock_of_its_arrival`, `a_restarted_node_takes_keys_only_for_epochs_never_opened` |
| ✅ | A insieme pieno i tag nuovi sono rifiutati e nessuno viene espulso | `a_full_epoch_refuses_new_tags_and_forgets_none` |

## Panic e memoria

| | Punto | Dove |
|---|---|---|
| ✅ | Zero `unsafe` (`forbid`). `unwrap`, `expect`, `panic!`, indici e aritmetica non controllata sono errori di lint nel codice di produzione | `Cargo.toml` |
| 👁 | Resta uno `split_at`, che non può fallire: le due lunghezze sono costanti | `core/request.rs` |
| 👁 | I testi in chiaro si azzerano alla distruzione con `zeroize::Zeroizing`. Nessun test lo osserva: servirebbe leggere memoria liberata, cioè `unsafe` | `core/plaintext.rs` |
| ⚠️ | Chi chiama `Request::new` tiene la propria copia di SURB e corpo e deve azzerarla da sé | `core/request.rs` |

## Limiti da sapere

- **Qui non c'è crittografia.** `FrameOpener` è un'interfaccia: la implementa `sigylowire-mix` con le librerie di `sigylowire-crypto`. I test di questo crate la riempiono con HKDF-SHA256 e ChaCha20-Poly1305, che non sono la suite della RFC e non sono post-quantistici: servono a rendere veri i test sui bit alterati, non a validare X-Wing o LIONESS.
- **Un payload alterato si scopre solo all'ultimo nodo**, e il riempimento dell'header non è autenticato. Lo prevede il formato (SW-035, SW-036).
- **Chi altera il payload lungo la strada brucia il tag del frame vero.** Segue dall'ordine normativo del §6.7. Chi può farlo potrebbe anche scartare il frame.
- **L'orologio è fidato.** Se salta in avanti, il nodo distrugge le chiavi delle epoche in corso e la finestra non torna indietro: evita i replay, ma ferma il nodo. Il controllo dell'ora spetta a chi chiama.
- **Il filtro è in memoria.** Dopo un riavvio si usa `EpochWindow::resuming_after` con l'epoca salvata da `EpochLog` (SW-042): il nodo rifiuta tutto fino alla chiave successiva, per circa un'ora. Se quel numero manca, chi chiama deve generare chiavi nuove: il core non può accorgersene.
- **Le chiavi nuove le porta chi chiama**, con `NodeIngress::install_key`, prima che si apra la loro epoca. Senza chiave ogni frame di quell'epoca è scartato.
- **Senza traffico** va chiamato `NodeIngress::advance_to` almeno una volta per epoca, altrimenti le chiavi scadute restano in memoria.
- **Manca la consegna al client.** L'ultimo hop di una risposta (`cmd` 0x03 della RFC, dal gateway al client) non è ancora un'azione di `FrameOpener`.
- **Il limite di frequenza per collegamento** (§6.7, passo 3) spetta a chi chiama `accept`.

## Dipendenze

| Crate | Perché |
|---|---|
| `thiserror` 2 | errori tipizzati senza codice ripetitivo |
| `rand_core` 0.10 | solo il trait `CryptoRng`: il generatore lo fornisce chi chiama |
| `subtle` 2.6 | confronti senza salti condizionati, invece di maschere scritte a mano |
| `zeroize` 1.9 | azzeramento che il compilatore non può eliminare |
| `chacha20`, `chacha20poly1305`, `hkdf`, `sha2` | solo nei test |
