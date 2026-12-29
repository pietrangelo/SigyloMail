# Trappole

Forme che sembrano corrette e indeboliscono il protocollo. Ogni voce ha il test che la rende impossibile da reintrodurre. Gli ID sono stabili: non si riusano e non si rinumerano.

## Metadati

| ID | Sembra giusto | Cosa rivela | Fai così | Test |
|---|---|---|---|---|
| M01 | leggere slot casuali come letture finte | uno slot mai scritto è riconoscibile | riempire da sé, via mixnet, parte degli slot finti | la casella vede la stessa distribuzione di esiti |
| M02 | leggere di più quando si aspetta posta | il ritmo segue la vita dell'utente | numero di FETCH fisso per epoca | stesso numero con zero e con molti messaggi |
| M03 | più slot in una sola FETCH | gli slot sono dello stesso client | uno slot per richiesta | il tipo della richiesta contiene un solo slot |
| M04 | ACK solo dopo una lettura utile | quali letture erano finte | ACK sempre, più scadenza | tanti ACK quante FETCH |
| M05 | errori di rete distinti | la causa del rifiuto | un solo esito osservabile | ogni causa produce la stessa risposta |
| M06 | ritrasmettere gli stessi byte | i due invii sono collegabili | nuovi strati a ogni invio | due invii dello stesso messaggio differiscono |
| M07 | intestazione del ratchet in chiaro nella cella | gli slot di una conversazione | secondo strato AEAD con chiave derivata dallo slot | nessun byte del ratchet visibile nella cella |
| M08 | tanti frammenti quanti ne servono | la dimensione del messaggio | classi di dimensione fisse | messaggi della stessa classe, stesso numero di frame |

## Degradazione e replay

| ID | Sembra giusto | Cosa succede | Fai così | Test |
|---|---|---|---|---|
| D01 | registrare il tag prima di verificare il MAC | chiunque avvelena il filtro | autenticare, poi registrare | un frame falso non blocca quello vero |
| D02 | `contains` e poi `insert` | due copie passano insieme | un'unica operazione atomica | N thread, stesso tag, un solo accettato |
| D03 | filtro solo in memoria | il riavvio riapre il replay | persistere, o rifiutare l'epoca corrente al riavvio | replay dopo riavvio rifiutato |
| D04 | negoziare la versione | downgrade e gruppi di utenti riconoscibili | una versione per epoca, legata alla derivazione delle chiavi | versione alterata rifiutata |
| D05 | accettare l'epoca ricevuta dal server | tracciamento o replay | epoca autenticata e monotona | un'epoca precedente è rifiutata |
| D06 | inviare e poi salvare il ratchet | un crash riusa chiave e nonce | salvare stato e outbox insieme, poi inviare | crash tra i due passi, nessun riuso |
| D07 | MAC dell'header come protezione del body | un mix marca il pacchetto | cifrario a blocco largo, verifica all'ultimo hop | bit-flip nel body rifiutato alla consegna |
| D08 | ripiegare sul solo X25519 se manca la chiave PQ | l'attaccante la toglie e ottiene il classico | fallire | prekey PQ assente o alterata, nessuna sessione |
| D09 | PQ solo nell'handshake | traffico registrato oggi, ratchet letto domani | ratchet con contributo PQ periodico | dopo N scambi la chiave dipende da un nuovo KEM |
| D10 | trattare `decapsulate` riuscita come prova di autenticità | ML-KEM non segnala un ciphertext alterato: restituisce un altro segreto | attendere la verifica del MAC o dell'AEAD | ciphertext alterato, errore dall'AEAD e nessun effetto sullo stato |

## Disponibilità

| ID | Sembra giusto | Cosa succede | Fai così | Test |
|---|---|---|---|---|
| A01 | `Vec::with_capacity(len_ricevuta)` | memoria decisa dall'attaccante | array a dimensione fissa | una lunghezza massima non alloca |
| A02 | espellere i tag vecchi a filtro pieno | replay riaperto | capienza per epoca, poi rifiuto esplicito | filtro pieno, il tag noto resta rifiutato |
| A03 | Bloom filter da solo | messaggi legittimi persi in silenzio | insieme esatto con capienza | nessun tag nuovo rifiutato sotto capienza |
| A04 | deposito aperto a chi conosce lo slot | slot saturato | prova di scrittura verificata dal nodo | deposito senza prova rifiutato |

## Rust

| ID | Sembra giusto | Cosa succede | Fai così | Test |
|---|---|---|---|---|
| R01 | RNG di test dietro una feature | l'unificazione delle feature la attiva in produzione | crate di test separato | `cargo tree -e normal` non lo contiene |
| R02 | `panic = "abort"` | le chiavi non vengono azzerate | `unwind` | controllo del profilo nel manifest |
| R03 | `#[derive(Debug)]` su una struct con chiavi | segreti nei log | `Debug` manuale oscurato | l'output non contiene i byte |
| R04 | lock tenuto attraverso `.await` | stallo del nodo | dominio sincrono, lock chiuso prima | lint `clippy::await_holding_lock` |

## Aggiungere una voce

Solo se il problema è stato riprodotto o discende da una scelta della specifica. Usa l'ID libero successivo nella sezione, scrivi il test nella stessa modifica e cita l'ID nel commento del test.
