# Checklist di audit: `sigylowire-crypto`

Riferimento: [RFC 0001](../../rfcs/0001-sigylowire-v0.1.md), §6.2, §6.3 e §13. È una revisione interna: test e codice sono stati scritti da agenti diversi, entrambi interni al progetto. **Non è un audit indipendente.**

Nessuna primitiva è scritta qui. La composizione però è nostra, e delle librerie crittografiche usate solo `chacha20` ha un audit noto, del 2020 e su una versione precedente. **Prima di un uso reale serve la revisione di un crittografo esterno, su questo crate e sulle librerie, a partire da `x-wing`, `ml-kem` e `lioness-rs`.**

Legenda: ✅ verificato da un test o dal compilatore · 👁 controllato leggendo il codice · ⚠️ limite aperto

## Primitive

| | Punto | Dove |
|---|---|---|
| ✅ | X-Wing riproduce i tre vettori ufficiali della bozza 11, in incapsulazione e decapsulazione (SW-100) | `encapsulation_reproduces_…`, `decapsulation_reproduces_the_official_vectors_of_draft_11` |
| ✅ | HKDF-Expand, SHA-256, ChaCha20 e HMAC riproducono i vettori di RFC 5869, FIPS 180-4, RFC 8439 e RFC 4231 | `tests/primitives.rs` |
| ✅ | HKDF-Extract coincide con l'HMAC che lo definisce. I vettori di RFC 5869 non hanno segreti di 32 byte e non passano dalla porta | `extraction_is_the_hmac_that_rfc_5869_defines` |
| ✅ | LIONESS coincide con una seconda composizione, che riproduce il vettore pubblicato di 512 byte, e con quella in Python su un payload intero | `the_payload_cipher_agrees_with_a_composition_that_passes_the_published_vector` |
| ⚠️ | Per LIONESS con ChaCha20 e BLAKE2b non esiste un vettore pubblicato di 11.576 byte | `payload.rs` |

## Uso delle primitive

| | Punto | Dove |
|---|---|---|
| ✅ | Entrambe le metà del ciphertext contano: cambiare solo ML-KEM o solo X25519 cambia il segreto (D13) | `changing_only_one_half_of_the_ciphertext_changes_the_secret`, `halves_of_two_ciphertexts_do_not_combine` |
| ✅ | Una quota X25519 di ordine basso è rifiutata, anche se il MAC del frame è giusto (SW-046) | `an_x25519_share_that_contributes_nothing_is_refused`, `a_header_built_on_a_share_that_contributes_nothing_is_refused` |
| ✅ | Una chiave pubblica con la metà ML-KEM non canonica è rifiutata. La metà X25519 non è giudicata | `a_public_key_that_is_not_canonical_is_refused` |
| ✅ | Se il MAC è falso, l'header resta cifrato. Contano tutti i 256 bit del MAC | `a_forged_header_is_refused_and_left_encrypted` |
| 👁 | Il MAC si verifica con `verify` di `hmac`, che confronta in tempo costante, prima di decifrare | `header.rs` |
| ✅ | Un bit cambiato nel payload rende casuale tutto il contenuto (SW-036) | `one_flipped_bit_makes_the_whole_payload_random` |
| 👁 | Ogni errore di `hkdf` e `lioness-rs` diventa `SuiteFailure`: nessuna chiave di zeri e nessun payload non cifrato | `kdf.rs`, `payload.rs` |

## Memoria

| | Punto | Dove |
|---|---|---|
| ✅ | `Debug` non mostra chiavi, nemmeno quelle pubbliche | `debug_output_never_shows_a_key` |
| 👁 | La chiave privata è un seme di 32 byte sullo heap, che `x-wing` azzera alla distruzione. Non si può copiare né rileggere | `kem.rs` |
| 👁 | Gli stati di hash, HMAC e ChaCha20 e le sottochiavi di LIONESS si azzerano grazie alle feature `zeroize`. `sha3` e `shake` sono nel manifest solo per attivarle dentro `x-wing` e `ml-kem` | `Cargo.toml` |
| ⚠️ | `NodePrivateKey::from_seed` lascia una copia del seme sullo stack: lo ha confermato una sonda interna. Vale anche per `generate`. Per evitarlo `x-wing` dovrebbe costruire la chiave direttamente nello heap | `kem.rs` |
| ⚠️ | La stessa sonda ha trovato sullo stack, dopo `wrap`, il segreto dello strato del primo hop e la sua casualità ML-KEM; dopo `open_header`, il segreto dello strato, la chiave del MAC e il tag di replay | librerie, `lib.rs` |
| ⚠️ | `x-wing` 0.1.1 non azzera il seme ML-KEM espanso (64 byte), la copia temporanea della chiave X25519 e il segreto ML-KEM prima del combinatore | libreria |
| ⚠️ | `ml-kem` 0.3.7 azzera la chiave privata, ma non il messaggio decifrato, la casualità ricavata, il segreto di rifiuto e i polinomi intermedi, compreso `s` prima della trasformata | libreria |
| ⚠️ | `hkdf` 0.13 non azzera i blocchi di uscita, cioè pezzi di chiave. `hmac` 0.13 non azzera la chiave estesa al blocco | libreria |
| ⚠️ | `lioness-rs` 0.2.0 azzera sottochiavi e chiavi di giro. Restano possibili le copie temporanee del costruttore e quelle del compilatore | libreria |

Nessun test osserva l'azzeramento: servirebbe leggere memoria liberata, cioè `unsafe`. I punti ⚠️ vengono dalla lettura del codice delle versioni in `Cargo.lock`.

## Tempi

| | Punto | Dove |
|---|---|---|
| ⚠️ | Il tempo costante **non è stato misurato**, né qui né sul codice compilato delle librerie. Ci si affida a come sono scritte | |
| ⚠️ | Una quota X25519 di ordine basso è scartata da 7 a 9 µs prima di un MAC falso, perché il nodo non deriva le chiavi. Chi la invia sa già di averla scelta: la differenza non dipende da un segreto | `kem.rs` |
| ⚠️ | Ogni decapsulazione espande di nuovo la chiave dal seme: `x-wing` conserva solo quello. È circa il 42% del suo tempo, speso a ogni frame anche falso, e rimette ogni volta in memoria gli intermedi elencati sopra | `kem.rs` |
| 👁 | `open_header` più `open_payload` richiedono circa **0,2 ms per frame**: da 196 a 231 µs secondo la posizione, media di 5.000 aperture | `tests/timing.rs` |

La misura è una sola, su **una sola macchina** virtuale (Intel Xeon a 2,30 GHz, un thread, `--release`, rustc 1.100.1). Indica l'ordine di grandezza, non le prestazioni di un nodo: mancano rete, filtro anti-replay e riempimento. Per ripeterla:

```sh
cargo test --release -p sigylowire-crypto --test timing -- --ignored --nocapture
```

## Limiti da sapere

- **La crittografia è solo quella degli strati di una richiesta.** SURB, comando `0x03`, handshake, ratchet, firme e credenziali non ci sono.
- **X-Wing è ancora una bozza.** Se la versione finale cambia, cambia la suite, e con essa il formato.
- **Una libreria che fallisce ferma l'operazione** con `SuiteFailure`, senza dire quale. Che l'operazione si fermi è verificato con una suite finta in `sigylowire-mix`. Con le librerie vere un test fa fallire HKDF (`an_expansion_beyond_the_limit_of_hkdf_is_a_failure`), ma non `lioness-rs`: lì la conversione dell'errore è solo letta.
- **Il generatore casuale è fidato.** Lo fornisce chi chiama: se si ripete, i segreti di due frame coincidono.
- **Chi chiama `from_seed`** possiede il seme e deve azzerarlo.

## Dipendenze

| Crate | Perché | Audit |
|---|---|---|
| `x-wing` 0.1 (con `ml-kem` 0.3) | KEM ibrido, bozza 11 | nessuno noto |
| `lioness-rs` 0.2 | cifrario a blocco largo | nessuno noto |
| `blake2` 0.11 | hash con chiave dentro LIONESS | nessuno noto |
| `chacha20` 0.10 | header, LIONESS | NCC Group, 2020, versione precedente: lo dichiara il README |
| `hmac` 0.13, `hkdf` 0.13, `sha2` 0.11 | header, derivazione, impronte | nessuno noto |
| `sha3` 0.12, `shake` 0.1 | usate da `x-wing` e `ml-kem`; nel manifest solo per attivare `zeroize` | nessuno noto |
| `rand_core`, `thiserror`, `zeroize` | trait del generatore, errori, azzeramento | |
