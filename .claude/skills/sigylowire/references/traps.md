# Trappole

Forme che sembrano corrette e indeboliscono il protocollo. Ogni voce ha il test che la rende impossibile da reintrodurre. Gli ID sono stabili: non si riusano e non si rinumerano.

## Metadati

| ID | Sembra giusto | Cosa rivela | Fai così | Test |
|---|---|---|---|---|
| M01 | leggere slot casuali come letture finte | uno slot mai scritto è riconoscibile | riempire da sé, via mixnet, parte degli slot finti | la casella vede la stessa distribuzione di esiti |
| M02 | leggere di più quando si aspetta posta | il ritmo segue la vita dell'utente | numero di FETCH fisso per epoca | stesso numero con zero e con molti messaggi |
| M03 | più slot in una sola FETCH | gli slot sono dello stesso client | uno slot per richiesta | il tipo della richiesta contiene un solo slot |
| M04 | ACK_DELETE solo sui flussi veri, oppure anche dopo una lettura vuota | quali flussi sono finti; dopo una lettura vuota cancella un `Blob` arrivato e mai letto | dopo ogni `Blob` aperto, su flussi veri e finti, verso entrambe le repliche (SW-061) | stesse cancellazioni per flussi veri e finti; FETCH vuota, poi DEPOSIT: il `Blob` resta |
| M05 | errori di rete distinti | la causa del rifiuto | un solo esito osservabile | ogni causa produce la stessa risposta |
| M06 | ritrasmettere gli stessi byte | i due invii sono collegabili | nuovi strati a ogni invio | due invii dello stesso messaggio differiscono |
| M07 | intestazione del ratchet in chiaro nel `Blob` | gli slot di una conversazione | secondo strato AEAD con chiave derivata dallo slot | nessun byte del ratchet visibile nel `Blob` |
| M08 | tanti frammenti quanti ne servono | la dimensione del messaggio | classi di dimensione fisse | messaggi della stessa classe, stesso numero di frame |
| M09 | mettere lo slot nell'header di routing | un pacchetto marcato perde il body ma arriva con lo slot leggibile | slot nel payload protetto dal cifrario a blocco largo | bit-flip nel body al primo hop, l'ultimo non recupera lo slot |
| M10 | accettare qualsiasi chiave di emissione delle credenziali | una chiave per utente lo rende tracciabile | una sola chiave al giorno per tutta la rete, pubblicata nel documento d'epoca (SW-090) | chiave assente dal documento, credenziale rifiutata |
| M11 | cancellare subito alla ricezione di ACK_DELETE | chi ha scritto lo slot lo rilegge e vede a che ora il contatto ha ritirato | effetto alla mezzanotte UTC (SW-062) | FETCH dopo ACK_DELETE: OK fino a mezzanotte, poi MISS |
| M12 | passare dal gateway dell'operatore che ospita la casella | un solo operatore vede IP, slot e orari | operatori diversi, altrimenti la richiesta aspetta (SW-013) | su molti percorsi casuali, mai lo stesso operatore |
| M13 | rigenerare solo il riempimento appena liberato dell'header | due mix complici si passano un segno attraverso un nodo onesto | riscrivere tutto il riempimento a ogni hop (SW-035) | segno in ogni byte del riempimento, assente in uscita |
| M14 | escludere l'operatore del gateway dalla scelta dei mix | la casella vede quale operatore non compare mai e ne ricava il gateway | scelta uniforme tra terne di operatori diversi, senza guardare gateway e casella (SW-010) | l'operatore del gateway compare tra i mix con la frequenza attesa |

## Degradazione e replay

| ID | Sembra giusto | Cosa succede | Fai così | Test |
|---|---|---|---|---|
| D01 | registrare il tag prima di verificare il MAC | chiunque avvelena il filtro | autenticare, poi registrare | un frame falso non blocca quello vero |
| D02 | `contains` e poi `insert` | due copie passano insieme | un'unica operazione atomica | N thread, stesso tag, un solo accettato |
| D03 | filtro solo in memoria | il riavvio riapre il replay | persistere, o rifiutare l'epoca corrente al riavvio | replay dopo riavvio rifiutato |
| D04 | negoziare la versione | downgrade e gruppi di utenti riconoscibili | una versione per epoca, legata alla derivazione delle chiavi | versione alterata rifiutata |
| D05 | accettare l'epoca ricevuta dal server | tracciamento o replay | documento d'epoca uguale per tutti, firmato da più autorità, monotono (SW-024, SW-025) | rifiutati un'epoca precedente e un documento con firme insufficienti |
| D06 | inviare e poi salvare il ratchet | un crash riusa chiave e nonce | salvare stato e outbox insieme, poi inviare | crash tra i due passi, nessun riuso |
| D07 | MAC dell'header come protezione del body | un mix marca il pacchetto | cifrario a blocco largo, verifica all'ultimo hop | bit-flip nel body rifiutato alla consegna |
| D08 | ripiegare sul solo X25519 se manca la chiave PQ | l'attaccante la toglie e ottiene il classico | fallire | prekey PQ assente o alterata, nessuna sessione |
| D09 | PQ solo nell'handshake | traffico registrato oggi, ratchet letto domani | ratchet con contributo PQ periodico | dopo N scambi la chiave dipende da un nuovo KEM |
| D10 | trattare `decapsulate` riuscita come prova di autenticità | ML-KEM non segnala un ciphertext alterato: restituisce un altro segreto | attendere la verifica del MAC o dell'AEAD | ciphertext alterato, errore dall'AEAD e nessun effetto sullo stato |
| D11 | ripristinare il ratchet da un backup e continuare | due copie dello stato producono la stessa chiave e lo stesso nonce | casualità fresca nella chiave di ogni messaggio, sessione nuova dopo un ripristino | due copie dello stesso stato, nessuna coppia chiave/nonce uguale |
| D12 | lasciare slot ed epoca fuori dai dati autenticati | un `Blob` vale anche in un'altra casella o epoca | legarli ai dati associati dell'AEAD | contesto cambiato, errore dell'AEAD anche con filtro vuoto |
| D13 | strati del mixnet solo X25519 | chi registra oggi legge domani il grafo sociale | KEM ibrido in ogni strato | la chiave di ogni strato cambia se cambia il segreto ML-KEM |
| D14 | dopo un riavvio senza storico, fidarsi dell'orologio per sapere quali epoche sono già aperte | con l'orologio indietro di pochi secondi un'epoca usata sembra nuova e il replay passa | salvare l'epoca più alta mai aperta prima del suo primo frame e ripartire dalla successiva (SW-042) | riavvio con orologio arretrato, replay rifiutato |

## Disponibilità

| ID | Sembra giusto | Cosa succede | Fai così | Test |
|---|---|---|---|---|
| A01 | `Vec::with_capacity(len_ricevuta)` | memoria decisa dall'attaccante | array a dimensione fissa | una lunghezza massima non alloca |
| A02 | espellere i tag vecchi a filtro pieno | replay riaperto | capienza per epoca, poi rifiuto esplicito | filtro pieno, il tag noto resta rifiutato |
| A03 | Bloom filter da solo | messaggi legittimi persi in silenzio | insieme esatto con capienza | nessun tag nuovo rifiutato sotto capienza |
| A04 | deposito aperto a chi conosce lo slot | slot saturato | prova di scrittura verificata dal nodo | deposito senza prova rifiutato |
| A05 | seguire qualsiasi salto del ratchet | un indice enorme impone milioni di derivazioni | limite al salto, controllato prima di derivare | oltre il limite, rifiuto con zero derivazioni |
| A06 | fermare il client quando un hash del documento d'epoca non coincide | una sola casella bugiarda spegne chi vuole | fermarsi solo con due documenti diversi e validi per la stessa epoca (SW-063) | hash falso da una casella: avviso, ritmo di invio invariato |
| A07 | dare credito iniziale a ogni nuova connessione | chi si riconnette supera il limite di frequenza | credito zero, maturato nel tempo (SW-092) | molte riconnessioni non inviano più di una connessione stabile |

## Rust

| ID | Sembra giusto | Cosa succede | Fai così | Test |
|---|---|---|---|---|
| R01 | RNG di test dietro una feature | l'unificazione delle feature la attiva in produzione | crate di test separato | `cargo tree -e normal` non lo contiene |
| R02 | `panic = "abort"` | le chiavi non vengono azzerate | `unwind` | controllo del profilo nel manifest |
| R03 | `#[derive(Debug)]` su una struct con chiavi | segreti nei log | `Debug` manuale oscurato | l'output non contiene i byte |
| R04 | lock tenuto attraverso `.await` | stallo del nodo | dominio sincrono, lock chiuso prima | lint `await_holding_lock`; per i guard tokio, che non vede, `await-holding-invalid-types = ["tokio::sync::MutexGuard"]` in `clippy.toml` |
| R05 | annullare una future dopo la registrazione del tag | il frame è perso in silenzio | completare l'inoltro in un task che non viene annullato | interruzione a ogni `.await`, nessun frame inoltrato due volte |
| R06 | `Zeroizing<Vec<u8>>` che cresce | la riallocazione lascia il segreto nel blocco liberato | array a dimensione fissa | un allocatore di test non trova il segreto nei blocchi liberati |

## Aggiungere una voce

Solo se il problema è stato riprodotto o discende da una scelta della specifica. Usa l'ID libero successivo nella sezione, scrivi il test nella stessa modifica e cita l'ID nel commento del test.
