# RFC 0001: SigyloWire v0.1

| | |
|---|---|
| Stato | Bozza, in revisione avversaria |
| Data | 2026-12-29 |
| Ambito | Protocollo di rete SigyloWire e obblighi del client SigyloMail |
| Codice | In corso, in `crates/`: questo documento resta la fonte per design, implementazione e test |

SigyloWire è un protocollo di messaggistica asincrona simile all'email: caselle, inoltro, client spesso offline. Protegge il contenuto e soprattutto i metadati: chi scrive a chi, da dove e quando. Combina un mixnet a strati con caselle cieche, e usa crittografia ibrida classica + post-quantistica (PQ) in ogni punto in cui un segreto registrato oggi potrebbe essere aperto domani.

**Non è pronto per proteggere persone reali.** Il codec a strati (§6) è una composizione nostra di primitive esistenti e richiede una revisione crittografica esterna prima di qualunque uso che non sia di prova.

**DEVE**, **NON DEVE** e **DOVREBBE** hanno il significato di RFC 2119 e RFC 8174. I requisiti `SW-nnn` sono verificabili: ognuno ha un test in §15. I numeri segnati *(stima)* sono calcoli, non misure.

## Indice

1. [Decisioni principali](#1-decisioni-principali)
2. [Vocabolario](#2-vocabolario)
3. [Modello di minaccia](#3-modello-di-minaccia)
4. [Architettura](#4-architettura)
5. [Tempo ed epoche](#5-tempo-ed-epoche)
6. [Wire format](#6-wire-format)
7. [Identità, slot e indirizzamento](#7-identità-slot-e-indirizzamento)
8. [Comandi](#8-comandi)
9. [Crittografia E2E](#9-crittografia-e2e)
10. [Traffico di copertura](#10-traffico-di-copertura)
11. [Anti-spam e DoS](#11-anti-spam-e-dos)
12. [Stato post-quantistico](#12-stato-post-quantistico)
13. [Librerie mature e parti nostre](#13-librerie-mature-e-parti-nostre)
14. [Casi limite](#14-casi-limite)
15. [Requisiti e test](#15-requisiti-e-test)
16. [Limiti accettati e questioni aperte](#16-limiti-accettati-e-questioni-aperte)
17. [Riferimenti](#17-riferimenti)

## 1. Decisioni principali

| Decisione | Scelta v0.1 | Prezzo |
|---|---|---|
| Strati del mixnet | KEM ibrido X-Wing per ogni hop, formato nello stile di Outfox | 1192 byte di header per strato |
| Taglia del frame | 16384 byte, unica | circa 43 MB al giorno in salita e 54 in discesa con il profilo standard |
| Autorizzazione sugli slot | Preimmagini di hash, nessuna firma | nessuna casella condivisa tra più di due persone |
| E2E | libsignal: PQXDH + Triple Ratchet | dipendenza git, uso esterno non supportato da Signal |
| Letture | Una per slot, a ritmo costante, anche su flussi finti | consegna in decine di minuti, non in secondi |
| Anti-spam | Token ciechi RSA più prova di lavoro opzionale | la non falsificabilità dei token non è PQ |
| Ammissione dei nodi | Elenco firmato da autorità note | rete non aperta a chiunque |

## 2. Vocabolario

Un concetto, un nome. La tabella collega il termine del dominio, i byte sul filo e la sezione che lo definisce.

| Termine | Significato | Sul filo | § |
|---|---|---|---|
| Frame | Unità trasmessa su ogni collegamento | 16384 byte | 6.1 |
| Strato | Porzione di header che un solo nodo può aprire | 1192 byte | 6.2 |
| Cella | Contenuto del payload aperto all'ultimo hop: richiesta o risposta | 11560 byte | 6.4 |
| SURB | Percorso di ritorno monouso | 4836 byte | 6.5 |
| Blob | Contenuto cifrato di uno slot, opaco per la casella | 6144 byte | 6.6 |
| Epoca | Periodo di validità delle chiavi dei mix, 1 ora | `u32` | 5 |
| Giorno di slot | Periodo di derivazione degli slot, 24 ore | `u32` | 5 |
| Documento d'epoca | Stato della rete, firmato dalle autorità | frame DIR | 5.3 |
| Edge | Nodo che fa insieme da gateway e da casella | `NodeId` di 32 byte | 4 |
| Flusso | Sequenza di slot in una sola direzione tra due contatti | mai visibile | 7 |
| Flusso finto | Flusso che il client scrive e legge da sé | identico a uno vero | 10 |
| `ReplayTag` | Impronta di un frame per un solo hop | mai trasmessa | 6.7 |
| `WriteCap` | Diritto di scrivere uno slot: (`w`, `hd`) | in DEPOSIT | 7.3 |
| `DeleteCap` | Diritto di cancellarlo: (`d`, `hw`) | in ACK_DELETE | 7.3 |

## 3. Modello di minaccia

### 3.1 Che cosa si promette

«Non associare in modo deterministico» è troppo debole: anche un'associazione corretta al 99% lo rispetta. La proprietà si misura con un gioco: l'avversario sceglie due configurazioni, per esempio «Alice scrive a Bruno» e «Alice scrive a Carla», il sistema ne esegue una a caso e lui deve indovinare quale. Il **vantaggio** è `|2·Pr[indovina] − 1|`: 0 significa che tira a caso, 1 che sa sempre la risposta.

| | Avversario | Che cosa vede o fa | Obiettivo v0.1 |
|---|---|---|---|
| A1 | Passivo locale (ISP, Wi-Fi) | Un estremo della rete | Sa che l'utente usa SigyloWire e quando è online. Sull'attività: vantaggio trascurabile |
| A2 | Edge curioso come gateway | IP e orari di connessione | Come A1. Non vede slot né contatti |
| A3 | Edge curioso come casella | Slot, blob, orari di arrivo | Non vede IP né identità. Correlazioni residue tra slot in §16 |
| A4 | Coalizione di edge e mix | Tutto ciò che vedono i nodi controllati | Protezione finché nel percorso c'è almeno un mix onesto e con traffico sufficiente (§3.2) |
| A5 | Attivo: replay, marcatura, blocco, attacco n−1 | Modifica, ritarda o scarta frame | Replay e modifiche non danno informazioni oltre alla perdita del frame. L'n−1 è rilevato, non impedito |
| A6 | Sybil e DoS | Molti client o nodi falsi | Nodi falsi esclusi dall'ammissione. Client falsi rallentati, non fermati |
| A7 | Passivo globale | Tutti i collegamenti | **Nessuna garanzia numerica nel lungo periodo.** Protezione parziale, da misurare in simulazione |
| A8 | Quantistico futuro che registra oggi | Archivia il traffico e lo apre in seguito | Contenuto, percorsi e slot restano protetti |
| A9 | Quantistico attivo | Rompe X25519, RSA ed Ed25519 in tempo reale | Riservatezza e anonimato restano. Può falsificare token (§11) |
| A10 | Compromissione temporanea del dispositivo | Copia le chiavi in un istante | Passato e futuro protetti nei limiti di §9.4 |

Fuori ambito: dispositivo compromesso in modo permanente, contatto malevolo che rivela ciò che riceve, sicurezza fisica, occultamento del fatto stesso di usare SigyloWire.

### 3.2 I limiti, in numeri

Esiste un limite teorico: contro un avversario globale un sistema può avere solo due proprietà tra anonimato forte, poca banda e bassa latenza [TRILEMMA]. SigyloWire paga in latenza e in banda, ma non quanto servirebbe per la garanzia forte.

**Servono utenti contemporanei.** I client sono la sola folla in cui nascondersi. Con il profilo standard, 2 mix per strato e ritardo medio di 60 s, in ogni mix sono presenti in media circa 1,75 frame per utente online *(stima)*: circa 90 con 50 utenti, 1750 con 1000. Il numero di frame, però, non supera mai il vero insieme di anonimato, cioè gli utenti online. Con 10 utenti l'anonimato è tra 10 persone, qualunque sia la crittografia.

**I mix malevoli contano.** Se una frazione `f` dei mix di ogni strato è controllata dall'avversario, un frame attraversa solo mix malevoli con probabilità `f³`. Con `f = 0,1` è 1 su 1000. Un client emette migliaia di frame al giorno, quindi qualche percorso intero verrà tracciato. Per collegare mittente e destinatario di uno stesso blob occorre controllare la casella che lo ospita **e** tracciare sia un DEPOSIT sia un FETCH dello stesso slot. Se la casella è già controllata, la probabilità è circa 1 su 7000 per messaggio *(stima, con f = 0,1 e circa 17 letture per replica)*. Su migliaia di messaggi non è un evento raro.

**Il tempo gioca contro.** Chi osserva a lungo chi è online e quali slot si riempiono può restringere i candidati con attacchi di intersezione. Su una rete reale come Nym, classificatori di flusso hanno raggiunto circa il 26–28% di veri positivi con l'1% di falsi positivi [MIXMATCH]. La difesa più efficace è restare online sempre, anche quando non si scrive.

**SW-001.** Il client DEVE mostrare un avviso di anonimato ridotto quando la stima pubblicata nel documento d'epoca è inferiore a 100 client online, e NON DEVE presentare la rete come anonima in quella condizione. La stima viene dai nodi, che possono mentire: è un'indicazione, non una prova.

**SW-002.** Prima di dichiarare un livello di anonimato, il progetto DEVE misurare il vantaggio di A3, A4 e A7 in un simulatore, con 50, 500 e 5000 utenti e 1, 7 e 30 giorni di osservazione, e pubblicare i risultati.

## 4. Architettura

```
 Richiesta                                                        
 client A ──TLS── edge G ──► mix L1 ──► mix L2 ──► mix L3 ──► edge M
                (gateway)                                    (casella)
 Risposta, tramite SURB
 client A ◄─TLS── edge G ◄── mix L3 ◄── mix L2 ◄── mix L1 ◄── edge M
```

- **Client.** Costruisce i percorsi, conserva i messaggi, emette traffico a ritmo costante. È l'unico a conoscere i contatti.
- **Mix.** Appartiene a uno di tre strati. Apre uno strato, trattiene il frame per il tempo indicato dal mittente, inoltra.
- **Edge.** Fa da gateway per i propri client e da casella per gli slot. I due ruoli DEVONO stare nello stesso nodo: così i mix L1 e L3 non distinguono richieste e risposte da chi le invia o le riceve.
- **Autorità.** Cinque, indipendenti. Firmano il documento d'epoca. Ne servono quattro.
- **Emettitore di token.** Firma token ciechi. Non vede slot né messaggi.

Una richiesta e la sua risposta attraversano sei mix. Ogni strato è scelto a caso in modo indipendente a ogni frame.

**SW-010.** Un nodo NON DEVE comparire in più di uno strato, e il documento d'epoca DEVE indicare l'operatore di ogni nodo. Il client sceglie i tre mix in modo uniforme tra le terne con operatori tutti diversi, **senza considerare** gli operatori del gateway e della casella. Se escludesse quello del gateway, la casella vedrebbe quali operatori non compaiono mai come ultimo mix e ne ricaverebbe i gateway del client.

**SW-011.** Il client DEVE usare **due gateway fissi**, di operatori diversi, con due flussi di frame indipendenti e di uguale frequenza. Ne cambia uno solo se resta irraggiungibile per più di 24 ore o esce dal documento d'epoca. Cambiarli spesso mostra l'utente a più osservatori.

**SW-013.** Una richiesta verso una casella DEVE entrare e tornare da un gateway di un operatore diverso da quello della casella. Con un solo gateway, l'edge che ospita anche lo slot vedrebbe da solo IP, slot e orari. Se l'altro gateway non è raggiungibile, la richiesta aspetta. Il prezzo è che due operatori, invece di uno, conoscono l'IP dell'utente.

**SW-012.** I collegamenti usano TLS 1.3 con il solo gruppo `X25519MLKEM768` [RFC10024] e certificati ML-DSA-65, verificati contro l'impronta nel documento d'epoca. Non c'è ripiego classico. La ripresa di sessione e i dati 0-RTT DEVONO essere disattivati.

Un frame corrisponde sempre a un record TLS, o a un gruppo di record di lunghezza fissa. Chi non può esporre il proprio IP al gateway può raggiungerlo tramite Tor: SigyloWire non lo richiede.

## 5. Tempo ed epoche

### 5.1 Epoca dei mix

Tutti i tempi sono secondi Unix UTC.

```
E(t)          = floor(t / 3600)
inizio(E)     = E · 3600
fine(E)       = inizio(E + 1)
accettata(E)  ⇔ inizio(E) − 900 ≤ t < fine(E) + 900
E_invio(t)    = floor((t + 600) / 3600)
```

**SW-020.** Un nodo accetta un frame solo se la sua epoca è accettata secondo l'orologio locale. Non possono essere vive più di due epoche insieme.

**SW-021.** Tutti i client DEVONO usare `E_invio(t)` per ogni frame e per ogni SURB. Una regola diversa renderebbe riconoscibile il client che la usa.

La regola funziona perché due finestre consecutive si sovrappongono per 1800 s, mentre andata e ritorno durano al massimo 1200 s:

| Caso peggiore | Istante | Limite | Margine |
|---|---|---|---|
| Ultimo invio con `E`, risposta dopo 1200 s, client indietro e nodo avanti di 120 s | `fine(E) + 840` | `fine(E) + 900` | 60 s |
| Primo invio con `E+1`, client avanti e nodo indietro di 120 s | `inizio(E+1) − 840` | `inizio(E+1) − 900` | 60 s |

**SW-022.** Alla fine della finestra il nodo DEVE cancellare insieme la chiave privata dell'epoca e il relativo insieme anti-replay. Mai uno senza l'altra: un insieme cancellato prima riapre il replay.

Il nodo installa la chiave di una nuova epoca mentre è in funzione: prima porta la finestra all'ora corrente e chiude le epoche scadute, poi conserva chiavi e insiemi anti-replay di quelle ancora aperte. Rifiuta la chiave di un'epoca già chiusa o esclusa da SW-042, e una seconda chiave per la stessa epoca.

### 5.2 Giorno di slot

`D(t) = floor(t / 86400)`. Regola la derivazione degli slot (§7), i token (§11) e la scadenza dei blob. È un tipo distinto dall'epoca e i due NON DEVONO essere confrontabili nel codice.

**SW-023.** Una casella accetta DEPOSIT con `slot_day` uguale al giorno corrente o al precedente, e al successivo solo negli ultimi 120 s del giorno. Un blob scade all'inizio del giorno `slot_day + 15`.

### 5.3 Documento d'epoca

Contiene: epoca, hash del documento precedente, versione e suite del protocollo, parametri della rete, elenco dei nodi con ruolo, strato, operatore, indirizzo, impronta TLS e chiavi X-Wing per le epoche `E`, `E+1`, `E+2`, insieme delle caselle per ogni giorno ancora leggibile, chiave dei token del giorno, difficoltà della prova di lavoro, stima dei client online.

**SW-024.** È valido solo se almeno 4 delle 5 autorità lo hanno firmato, ciascuna con **due** firme valide sugli stessi byte: Ed25519 e ML-DSA-65. Con quattro firme su cinque, due documenti diversi per la stessa epoca richiedono almeno tre autorità disoneste.

**SW-025.** Il client DEVE rifiutare un documento con epoca inferiore all'ultima accettata, o che non si colleghi per hash alla catena nota. Il primo documento di ogni giorno UTC contiene anche l'hash del primo documento del giorno prima: chi torna dopo un'assenza verifica solo quelli, al massimo 14 invece di 336. Dopo più di 14 giorni valgono solo le firme, e il client lo segnala. DEVE scaricarlo sempre per intero: chiedere solo alcuni nodi rivelerebbe i percorsi.

**SW-026.** L'insieme delle caselle del giorno `D` è fissato alle 12:00 UTC di `D−1` e non cambia più. Mittente e destinatario calcolano così le stesse posizioni anche se una casella cade.

**SW-027.** Senza un documento valido per l'epoca corrente, il client smette di inviare. NON DEVE usare chiavi vecchie né ripiegare su un percorso ridotto.

La codifica del documento è binaria e canonica, e sarà fissata in una RFC separata. Dimensione: con 50 nodi, la parte che cambia ogni ora è circa 81 KB, cioè 5 frame *(stima)*. Con centinaia di nodi le chiavi PQ diventano il costo principale e l'epoca andrà allungata.

### 5.4 Orologi

**SW-028.** La tolleranza è di ±120 s. Il client DEVE confrontare il proprio orologio con il documento d'epoca e, se lo scarto è maggiore, correggere usando almeno tre fonti indipendenti. Roughtime [RFC10049] è adatto, ma è un protocollo sperimentale. L'orologio del client NON DEVE mai comparire in un messaggio, nemmeno in un errore.

## 6. Wire format

Interi big-endian. Offset e lunghezze in byte. Concatenazione: `‖`.

### 6.1 Frame

| Offset | Lunghezza | Campo | Valore |
|---:|---:|---|---|
| 0 | 1 | `version` | `0x01` |
| 1 | 1 | `kind` | `0x01` MIX, `0x02` PAD, `0x03` DIR, `0x04` DELIVER |
| 2 | 1 | `suite` | `0x01` |
| 3 | 1 | `flags` | `0x00` |
| 4 | 4 | `epoch` | `u32` |
| 8 | 32 | `dest` | dipende da `kind` |
| 40 | 4768 | `header` | strati, §6.2 |
| 4808 | 11576 | `payload` | §6.3 |
| **16384** | | | |

| `kind` | Collegamento ammesso | `dest` | Trattamento |
|---|---|---|---|
| MIX | client→gateway, nodo→nodo | `NodeId` di chi deve aprire l'header | §6.2, §6.7 |
| PAD | client↔gateway | zero | riempimento casuale, scartato |
| DIR | client↔gateway | zero | documento d'epoca e token, §8.5 |
| DELIVER | gateway→client | `surb_id` (16) ‖ zero (16) | header casuale da ignorare, §6.5 |

**SW-030.** Un frame con lunghezza diversa da 16384 DEVE essere scartato prima di allocare memoria in base al suo contenuto. Lo stesso vale per `version`, `suite` o `flags` diversi dai valori in tabella, e per un `kind` non ammesso su quel collegamento.

**SW-031.** Non esiste negoziazione di versione. Versione e suite sono fissate dal documento d'epoca, uguali per tutti. Questo toglie sia il downgrade sia la divisione degli utenti in gruppi.

**SW-032.** Un nodo scarta un MIX con `dest` diverso dal proprio `NodeId` prima della decapsulazione. Un gateway accetta dal client solo `dest` che siano mix L1 e inoltra il frame senza aprirlo.

`dest` non è autenticato direttamente: il `NodeId` entra nella derivazione delle chiavi, quindi un frame dirottato non si apre.

**Perché 16 KB.** Un header per quattro nodi occupa 4768 byte e la richiesta ne contiene un secondo dentro il SURB. Con 12288 byte resterebbero circa 2,2 KB per il blob, meno del primo messaggio PQXDH misurato (§9.2).

### 6.2 Header a strati

Uno strato per ognuno dei quattro nodi che aprono il frame: L1, L2, L3 e l'edge finale.

```
Strato_j = ct_j (1120) ‖ c_j ‖ mac_j (32)
c_j      = ChaCha20(ke_j, nonce = 0, routing_j (40) ‖ Strato_{j+1})
mac_j    = HMAC-SHA256(km_j, frame[0..8] ‖ ct_j ‖ c_j)
Strato_5 = vuoto
|Strato_j| = (5 − j) · 1192        →  4768, 3576, 2384, 1192
```

`ChaCha20(k, nonce = 0, x)` è lo XOR di `x` con il keystream di RFC 8439: nonce di 12 byte a zero, contatore iniziale 0. `frame[0..8]` sono i byte da 0 a 7 del frame, sempre con `kind` = MIX (`0x01`), anche quando il client prepara un SURB e il frame non esiste ancora: `epoch` è allora quella del SURB.

| `routing_j` | Lunghezza | Campo |
|---:|---:|---|
| 0 | 1 | `cmd`: `0x01` inoltra, `0x02` consegna alla casella, `0x03` consegna al client |
| 1 | 3 | zero |
| 4 | 4 | `delay_ms`, `u32`, al massimo 600.000; zero per gli edge |
| 8 | 32 | `NodeId` successivo; oppure zero; oppure `session_id` (16) ‖ `surb_id` (16) |

Ogni posizione ammette solo questi valori. Tutto il resto è un **routing non valido**:

| Posizione | `cmd` | Byte 1–3 | `delay_ms` | Byte 8–39 |
|---|---|---|---|---|
| `j` = 1, 2, 3 (mix) | `0x01` | zero | da 0 a 600.000 | `NodeId` successivo |
| `j` = 4 (edge), richiesta | `0x02` | zero | 0 | zero |
| `j` = 4 (edge), risposta | `0x03` | zero | 0 | `session_id` ‖ `surb_id` |

**SW-045.** Un nodo DEVE scartare un frame con routing non valido anche se l'header è autentico. Il controllo fa parte del passo 4 di §6.7: precede la registrazione di `rt`, che quindi resta fuori dall'insieme anti-replay.

Derivazione al nodo `j`, con `sk` la chiave privata X-Wing dell'epoca:

```
ss    = XWing.Decapsulate(sk, ct_j)
prk   = HKDF-Extract-SHA256(salt = "SigyloWire/1/layer", ikm = ss)
ctx   = frame[0..8] ‖ NodeId_j ‖ j (1) ‖ SHA-256(ct_j)
kh    = HKDF-Expand(prk, "header"  ‖ ctx, 32)
ke    = HKDF-Expand(kh,  "enc", 32)
km    = HKDF-Expand(kh,  "mac", 32)
kp    = HKDF-Expand(prk, "payload" ‖ ctx, 192)
rt    = HKDF-Expand(prk, "replay"  ‖ ctx, 32)
```

HKDF è quello di RFC 5869. Le stringhe tra virgolette sono ASCII, senza terminatore né lunghezza. `info` è la semplice concatenazione dei byte indicati: non è ambigua, perché `ctx` ha sempre 73 byte e nessuna etichetta è prefisso di un'altra. `j` è un solo byte, da `0x01` a `0x04`: è la posizione del nodo che apre, che il nodo conosce dalla topologia e non legge dal frame. `NodeId_j` è il `NodeId` dello stesso nodo. `SHA-256(ct_j)` copre tutti i 1120 byte.

La cifratura dell'header è *encrypt-then-MAC*: il nodo verifica `mac_j` in tempo costante prima di decifrare. In questo documento «AEAD dell'header» indica questa costruzione. Il nonce fisso è sicuro perché ogni chiave cifra un solo messaggio: ogni `ct` viene da un'incapsulazione nuova.

**Perché non ChaCha20-Poly1305.** La prova di Outfox richiede che un header si apra con una sola chiave (AEAD *committing*). Poly1305 non lo garantisce. Un MAC HMAC-SHA256 intero di 32 byte, con `ke` e `km` derivate dalla stessa `kh`, vincola la chiave finché SHA-256 resiste alle collisioni. Costa 16 byte per strato. Il MAC NON DEVE essere troncato.

**SW-033.** Ogni strato DEVE usare una nuova incapsulazione. Riusare `ct`, `ss` o un header già inviato è vietato, anche nelle ritrasmissioni.

**SW-034.** X-Wing non segnala un ciphertext alterato: restituisce un altro segreto. Il nodo NON DEVE trattare la decapsulazione come una prova di autenticità né modificare alcuno stato prima che l'AEAD sia verificato.

**SW-046.** Se il risultato di X25519 nella decapsulazione è di 32 byte a zero, il nodo DEVE scartare il frame come uno non autentico. Succede solo quando gli ultimi 32 byte di `ct_j` sono un punto di ordine basso: il segreto dipenderebbe dal solo ML-KEM. La bozza di X-Wing non chiede questo controllo, e nessun mittente onesto ne è toccato. Chi incapsula non lo ripete: un nodo con una chiave pubblica debole può comunque rivelare il proprio segreto.

**Taglia costante.** L'header utile si accorcia di 1192 byte a ogni hop. Prima di inoltrare, il nodo `j` scrive `Strato_{j+1}` all'inizio del campo e riscrive con byte casuali **tutti** i `j · 1192` byte che seguono.

**SW-035.** Il riempimento DEVE venire da un CSPRNG ed essere riscritto per intero a ogni hop, compresa la parte scritta dal nodo precedente. Se un nodo onesto sostituisse solo i byte che ha liberato, due mix complici si passerebbero un segno attraverso di lui. Non è autenticato: un'alterazione lì non viene rilevata e non serve a marcare il frame, perché il nodo onesto successivo la cancella. Il nodo sa in quale strato si trova. È implicito in una topologia a strati e non è un segreto.

**SW-044.** Un mix scarta un frame con `delay_ms` oltre 600.000. Senza un massimo, pochi client potrebbero occupare il pool per ore.

**Differenza da Sphinx.** Sphinx classico ricava un nuovo elemento pubblico a ogni hop con un'operazione che i KEM non hanno. Ogni nodo ha quindi bisogno del proprio ciphertext. La soluzione segue Outfox [OUTFOX], che ha una prova nel modello UC. Le differenze da Outfox (taglia costante, contesto nella derivazione, cifratura dell'header) vanno riesaminate rispetto a quella prova: vedi Q1 in §16.

### 6.3 Payload

Il payload è cifrato a strati con LIONESS, un cifrario a blocco largo: cambiare un solo bit rende casuale tutto il contenuto dopo l'apertura.

```
interno = zero (16) ‖ cella (11560)
payload = Enc(kp_1, Enc(kp_2, Enc(kp_3, Enc(kp_4, interno))))
```

LIONESS [LIONESS] è qui la rete di Feistel a quattro giri costruita su due primitive, senza altri parametri:

- `S(k, n)`: i primi `n` byte del keystream ChaCha20 [RFC 8439] con chiave `k` di 32 byte, nonce di 12 byte a zero, contatore iniziale 0;
- `H(k, m)`: BLAKE2b [RFC 7693] di `m` con chiave `k` di 64 byte e uscita di 32 byte, usando la chiave nativa di BLAKE2b, non HMAC; sale e personalizzazione assenti.

```
kp     = K1 (32) ‖ K2 (64) ‖ K3 (32) ‖ K4 (64)
blocco = L (32) ‖ R (11544)

Enc:  R = R ⊕ S(L ⊕ K1, |R|)        Dec:  L = L ⊕ H(K4, R)
      L = L ⊕ H(K2, R)                    R = R ⊕ S(L ⊕ K3, |R|)
      R = R ⊕ S(L ⊕ K3, |R|)              L = L ⊕ H(K2, R)
      L = L ⊕ H(K4, R)                    R = R ⊕ S(L ⊕ K1, |R|)
```

I giri si eseguono dall'alto in basso e ognuno usa i valori aggiornati dal precedente. L'uscita è `L ‖ R`. La stessa costruzione, con la stessa divisione della chiave, vale per la chiave derivata da `ks` in §6.5.

Ogni nodo applica `Dec` con la propria `kp`. Chi apre l'ultimo strato verifica i 16 byte a zero in tempo costante e, se non corrispondono, scarta in silenzio:

- in una **richiesta** (`cmd` `0x02`) è l'edge finale, dopo il proprio `Dec`;
- in una **risposta** (`cmd` `0x03`) è il client, dopo l'apertura con la chiave derivata da `ks` (§6.5). Per il gateway quei byte sono ancora cifrati: NON DEVE controllarli e consegna il payload così com'è. Per il client una risposta scartata equivale a una risposta persa (§14).

**SW-036.** Nessun dato utile all'instradamento verso lo slot può stare nell'header. Un nodo che marca il payload distrugge quindi anche `slot_id`, e l'edge finale non ha nulla da correlare oltre alla perdita.

Resta un segnale di un bit: se il primo e l'ultimo nodo sono complici, un frame distrutto all'inizio e illeggibile alla fine conferma il percorso. Vale per le richieste: in una risposta il gateway non distingue un payload alterato da uno integro. È un limite noto di questa famiglia di formati [EROR]. L'attacco costa la perdita del frame, che i loop rendono osservabile (§10).

### 6.4 Cella

Offset fissi, nessun campo lunghezza.

| Richiesta | Lunghezza | Campo |
|---:|---:|---|
| 0 | 1 | `op` |
| 1 | 3 | zero |
| 4 | 4836 | SURB |
| 4840 | 6720 | corpo, §8 |

| Risposta | Lunghezza | Campo |
|---:|---:|---|
| 0 | 1 | `op` con il bit `0x80` |
| 1 | 1 | `stato`: `0` OK, `1` MISS, `2` REFUSED |
| 2 | 2 | zero |
| 4 | 11556 | corpo, §8 |

**SW-037.** Tutti i campi riservati e la parte inutilizzata del corpo DEVONO essere zero. Se non lo sono, la casella risponde REFUSED, senza indicare la causa.

### 6.5 SURB

| Offset | Lunghezza | Campo |
|---:|---:|---|
| 0 | 4 | `epoch` |
| 4 | 32 | primo hop, un mix L1 |
| 36 | 4768 | header già costruito: L1, L2, L3, gateway del client |
| 4804 | 32 | `ks`, da cui si deriva la chiave LIONESS della risposta |

Chi risponde cifra `zero (16) ‖ cella` con la chiave derivata da `ks`, mette nel frame l'header, l'`epoch` del SURB e il primo hop come `dest`, e lo invia. L'`epoch` è sempre quella del SURB, mai quella corrente di chi risponde: `mac_j` la copre. Ogni hop applica `Dec`. Il gateway legge `session_id` e `surb_id` e consegna un frame DELIVER. Il client ritrova le chiavi tramite `surb_id`, riapplica `Enc` con quelle dei nodi in ordine inverso, poi apre con la chiave derivata da `ks` e verifica i 16 byte a zero (§6.3).

`HKDF-Expand(ks, "SigyloWire/1/surb", 192)` produce la chiave LIONESS. `ks` DEVE essere di 32 byte casuali uniformi, nuovi per ogni SURB: per questo si usa direttamente come PRK, senza `HKDF-Extract`.

**SW-038.** Un SURB vale una volta sola. Il client DEVE cancellarne le chiavi all'arrivo della risposta o un'ora dopo la fine della finestra dell'epoca, e scartare in silenzio `surb_id` ignoti o già usati. `session_id` è casuale, scelto dal client a ogni connessione al gateway.

### 6.6 Blob e padding

```
imbottito = len (u16) ‖ messaggio ‖ zeri, fino a 6104 byte
blob      = nonce (24) ‖ XChaCha20-Poly1305(k_blob, nonce, ad, imbottito) ‖ tag (16)
ad        = "SigyloWire/1/blob" ‖ slot_day (u32) ‖ slot_id (32)
```

**SW-039.** Il padding è deterministico e canonico. La rimozione fallisce se `len > 6102` o se un byte di riempimento non è zero. Il controllo avviene dopo la verifica dell'AEAD, scorre tutti i byte senza uscita anticipata e dà un unico errore.

Il secondo strato AEAD serve perché l'intestazione del ratchet è in chiaro: senza, la casella collegherebbe gli slot della stessa conversazione. Il nonce è casuale perché uno stato ripristinato da un backup può riscrivere lo stesso slot con la stessa chiave.

### 6.7 Elaborazione al nodo e anti-replay

L'ordine è normativo:

1. lunghezza e prefisso (SW-030);
2. `dest` (SW-032) ed epoca (SW-020);
3. limite di frequenza del collegamento (§11.3), prima di qualunque operazione con chiave privata;
4. decapsulazione (SW-046), derivazione, AEAD dell'header, controllo del routing (SW-045);
5. `check_and_insert(epoch, rt)` in una sola operazione atomica;
6. `Dec` del payload e, solo con `cmd` `0x02`, verifica dei 16 byte a zero (§6.3);
7. attesa di `delay_ms`, poi inoltro o consegna.

**SW-040.** L'inserimento avviene solo dopo la verifica dell'AEAD, altrimenti chiunque potrebbe riempire l'insieme o bloccare un frame legittimo.

**SW-041.** L'insieme dei tag è **esatto**, con capienza fissa per epoca. Esiti: `Fresh`, `Replay`, `Full`. A insieme pieno il frame viene scartato: è vietato espellere tag vecchi. Un filtro di Bloom non è ammesso come unica struttura, perché i suoi falsi positivi sono perdite silenziose.

**SW-042.** Prima di accettare il primo frame di un'epoca, il nodo DEVE salvare in modo durevole il numero dell'epoca più alta mai aperta. Dopo un riavvio senza un insieme integro e persistente, accetta solo epoche successive **sia** a quel numero **sia** a tutte quelle aperte secondo l'orologio. L'orologio da solo non basta: se è tornato indietro di pochi secondi, un'epoca già usata sembra non ancora aperta e il replay riesce. Se il numero salvato manca o è illeggibile, il nodo genera nuove chiavi e attende che un documento d'epoca le pubblichi.

Il riavvio costa fino a circa un'ora di indisponibilità, circa tre se servono chiavi nuove. L'alternativa è scrivere i tag su disco prima di inoltrare.

**SW-043.** Ogni scarto è silenzioso e identico verso l'esterno. Il nodo può contare le cause in forma aggregata, mai per collegamento o per frame.

Dimensionamento: con un limite di 500 frame al secondo per nodo, una finestra di 5400 s contiene 2,7 milioni di tag, cioè 86 MB di soli dati. Il pool di attesa contiene in media 500 × 60 × 16 KB, circa 490 MB, ma va dimensionato sul caso peggiore: con tutti i ritardi a 600 s servono **4,9 GB**. Un nodo con meno memoria DEVE abbassare il proprio limite di frequenza in proporzione.

## 7. Identità, slot e indirizzamento

### 7.1 Nessun identificatore globale

Non esistono indirizzi pubblici permanenti né elenchi di utenti. Per ogni contatto il client genera **un'identità separata**: due contatti che confrontano ciò che sanno non trovano nulla in comune.

### 7.2 Invito

Il contatto nasce da un invito monouso, consegnato fuori banda (codice QR o canale già fidato):

| Campo | Byte |
|---|---:|
| versione, flag | 2 |
| giorno di scadenza | 4 |
| segreto `inv` | 32 |
| SHA-256 delle chiavi pubbliche d'identità dell'invitante | 32 |
| checksum (primi 4 byte di SHA-256) | 4 |

Sono 74 byte. Il bundle PQXDH, troppo grande per un QR, sta in uno slot derivato da `inv`:

1. Alice genera l'invito e deposita il bundle, con 32 byte casuali `ra`, nel flusso `inv/A`. Lo ripete ogni giorno fino alla scadenza, sempre con `n = 0`.
2. Bruno lo legge, verifica l'impronta, avvia PQXDH e deposita il primo messaggio, con `rb`, nel flusso `inv/B`.
3. Entrambi derivano le radici dei due flussi definitivi e abbandonano quelli dell'invito.

```
pinv        = HKDF-Extract(salt = "SigyloWire/1/invite", ikm = inv)
R[inv/A, D] = HKDF-Expand(pinv, "SigyloWire/1/flow/inv-A" ‖ D, 32)
R[inv/B, D] = HKDF-Expand(pinv, "SigyloWire/1/flow/inv-B" ‖ D, 32)
D0          = slot_day del primo messaggio di Bruno
base        = HKDF-Extract(salt = inv, ikm = ra ‖ rb)
R[A→B, D0]  = HKDF-Expand(base, "SigyloWire/1/flow/A>B" ‖ D0, 32)
R[B→A, D0]  = HKDF-Expand(base, "SigyloWire/1/flow/B>A" ‖ D0, 32)
```

I flussi dell'invito non hanno catena giornaliera: chi legge può così calcolare un giorno qualunque fino alla scadenza. Alice conosce `D0` perché è il giorno dello slot in cui trova la risposta. `rb` viaggia dentro PQXDH. `ra` è cifrato con una chiave derivata da `inv`.

**SW-050.** Un invito vale per una sola risposta. Bundle assente, impronta errata o prekey PQ mancante significano nessuna sessione, senza ripiego. Il client DEVE offrire il confronto di un codice di sicurezza: chi intercetta l'invito può rispondere per primo.

### 7.3 Derivazione degli slot

Per ogni flusso, giorno `D`, contatore `n` che riparte da 0 ogni giorno, e casella `M`:

```
R[D+1]            = HKDF-Expand(R[D], "SigyloWire/1/next-day", 32)
seme              = HKDF-Expand(R[D], "SigyloWire/1/place" ‖ D ‖ n, 32)
w ‖ d ‖ k_blob    = HKDF-Expand(R[D], "SigyloWire/1/slot" ‖ D ‖ n ‖ NodeId_M, 96)
hw                = SHA-256("SigyloWire/1/hw" ‖ w)
hd                = SHA-256("SigyloWire/1/hd" ‖ d)
slot_id           = SHA-256("SigyloWire/1/slot-id" ‖ hw ‖ hd)
```

`D` e `n` sono `u32`.

- **FETCH** mostra solo `slot_id`: chi legge non rivela come scrivere.
- **DEPOSIT** rivela `w` e `hd`. La casella ricalcola `slot_id`.
- **ACK_DELETE** rivela `d` e `hw`. La casella ricalcola `slot_id`.

Non servono firme, che in versione PQ occuperebbero migliaia di byte: la sicurezza dipende solo da SHA-256 e HKDF. Gli slot di giorni, contatori e caselle diversi sono indistinguibili da valori casuali indipendenti.

**Posizione.** Le due repliche stanno nelle due caselle con il punteggio `SHA-256(seme ‖ NodeId_M)` più alto tra quelle del giorno `D`. Il seme è segreto, quindi nessuno può scegliere di ospitare uno slot preciso.

**SW-051.** Le due repliche DEVONO avere `slot_id`, chiave e nonce diversi ed essere inviate in momenti indipendenti. Due caselle complici non possono così riconoscere le copie dello stesso messaggio dal loro contenuto.

**SW-052.** Uno slot si scrive una volta sola. Il mittente DEVE salvare su disco blob e stato del ratchet, in un'unica transazione, prima del primo invio, e ritrasmettere sempre gli stessi byte di blob alla stessa casella, in un frame nuovo.

**SW-053.** Il mittente cancella `R[D]` 12 ore dopo la fine di `D`. Il destinatario la conserva fino alla scadenza dei blob di quel giorno.

### 7.4 Rotazione e recupero

La catena giornaliera protegge il passato. Per recuperare dopo una compromissione, ogni direzione rinnova la radice almeno ogni 7 giorni:

1. il mittente invia RESEED, con 32 byte casuali `x` e un giorno di attivazione `D*` ad almeno 3 giorni;
2. se riceve la conferma E2E prima di `D*`, da quel giorno usa `R*[D*] = HKDF-Extract(salt = R[D*], ikm = x)`; altrimenti continua con la vecchia radice e riprova;
3. il destinatario, da `D*`, legge entrambe le varianti finché non ne trova una valida, poi cancella l'altra.

Il passo 3 serve perché il destinatario non può sapere se la propria conferma è arrivata.

### 7.5 Fuori ambito in v0.1

Gruppi, più dispositivi per lo stesso utente e indirizzi pubblici aperti a chiunque. I gruppi richiedono diritti di sola lettura distinti, come quelli di BACAP [PIGEONHOLE]. Un indirizzo pubblico riapre il problema dello spam e quello della saturazione degli slot.

## 8. Comandi

Ogni comando è una cella dentro un frame, e ogni richiesta porta un SURB e riceve una risposta. Dall'esterno sono tutti uguali. La casella finale vede invece `op`.

### 8.1 DEPOSIT (`0x01`)

| Corpo | Lunghezza | Campo |
|---:|---:|---|
| 0 | 4 | `slot_day` |
| 4 | 32 | `w` |
| 36 | 32 | `hd` |
| 68 | 354 | token, §11.1 |
| 422 | 32 | prova di lavoro: nonce (16) ‖ soluzione (16) |
| 454 | 2 | zero |
| 456 | 6144 | blob |
| 6600 | 120 | zero |

La casella controlla, in quest'ordine: campi riservati, giorno, prova di lavoro, validità del token (firma, chiave, contesto), slot. Se il token è già speso lo verifica **solo quando lo slot è libero**, nella stessa transazione della scrittura. Altrimenti chi ripete un DEPOSIT dopo una risposta persa riceverebbe REFUSED per un blob già scritto.

| Condizione | Esito | Effetto |
|---|---|---|
| slot libero, token non speso | OK | scrive blob e consuma il token, insieme |
| slot libero, token già speso | REFUSED | nessuno |
| slot occupato dallo stesso blob | OK | nessuno, il token non viene consumato |
| slot occupato da un altro blob | REFUSED | nessuno |
| slot cancellato | OK | nessuno: il blob viene scartato |
| controllo fallito o casella piena | REFUSED | nessuno |

OK significa «scritto in quella casella», non «consegnato».

### 8.2 FETCH (`0x02`)

Corpo: `slot_id` (32), poi zero. Risposta OK: blob (6144) all'offset 0, poi zero. Risposta MISS: tutto zero.

**SW-060.** Una richiesta contiene un solo slot. Più slot insieme rivelerebbero che appartengono allo stesso client. FETCH non modifica nulla.

### 8.3 ACK_DELETE (`0x03`)

| Corpo | Lunghezza | Campo |
|---:|---:|---|
| 0 | 4 | `slot_day` |
| 4 | 32 | `d` |
| 36 | 32 | `hw` |
| 68 | 6652 | zero |

**SW-061.** Dopo ogni blob **ricevuto e aperto con successo**, su flussi veri e finti, il client invia un ACK_DELETE a ciascuna delle due repliche, con ritardi indipendenti. Non lo invia mai dopo un MISS o un blob che non si apre.

Un ACK anche dopo le letture vuote non nasconderebbe nulla, perché la casella conosce già l'esito di ogni FETCH, e potrebbe cancellare un blob arrivato nel frattempo e mai letto. L'hash del blob dentro la richiesta eviterebbe quel caso, ma impedirebbe di cancellare la seconda replica: il client non l'ha letta e, per SW-051, i suoi byte sono diversi.

**SW-062.** La cancellazione ha effetto alla mezzanotte UTC successiva. Fino ad allora FETCH continua a rispondere OK. Chi ha scritto uno slot può infatti rileggerlo: con una cancellazione immediata, il passaggio da OK a MISS gli direbbe a che ora il contatto ha ritirato la posta. Resta visibile il giorno.

La casella conserva un segno di 32 byte per gli slot cancellati fino alla scadenza, così un vecchio DEPOSIT non li riporta in vita. Per uno slot mai scritto risponde OK e **non salva nulla**: altrimenti, senza pagare un token, si potrebbe riempire la memoria.

ACK_DELETE libera spazio. Non è una garanzia di cancellazione: una casella curiosa può tenere una copia. La **conferma di ricezione** tra persone è un'altra cosa, viaggia nel contenuto E2E (§9.3).

### 8.4 EPOCH_SYNC (`0x04`)

Il corpo è zero. La risposta contiene `epoch` (4) e SHA-256 del documento d'epoca (32) che la casella sta usando.

**SW-063.** Il client DEVE eseguire EPOCH_SYNC almeno ogni 6 ore verso una casella scelta a caso, tramite il mixnet. Poiché la casella non sa chi chiede, un gateway che serve a un solo utente un documento diverso o vecchio viene scoperto. Se per la stessa epoca gli hash differiscono, l'hash da solo non prova nulla: una casella può mentire. Il client interroga altre due caselle di operatori diversi e scarica il documento anche dall'altro gateway, continuando intanto a inviare allo stesso ritmo. Smette di inviare **solo** se ottiene due documenti diversi per la stessa epoca, ciascuno con 4 firme valide. In quel caso li conserva e avvisa l'utente. Se resta solo la discordanza degli hash, la segnala senza fermarsi.

### 8.5 Frame DIR

Il documento serve per costruire il primo percorso, quindi arriva dal gateway sul collegamento TLS. Non è un segreto ed è firmato.

| Offset nel frame | Lunghezza | Campo |
|---:|---:|---|
| 40 | 1 | `op`: `1` GET, `2` PART, `3` TOKEN_REQ, `4` TOKEN_RESP |
| 41 | 3 | zero |
| 44 | 2 | `part` |
| 46 | 2 | `total` |
| 48 | 4 | byte utili in questa parte |
| 52 | 16332 | dati, poi zeri |

**SW-064.** `total` non può superare 256 e deve restare uguale tra le parti. Un documento con hash o firme errate viene scartato per intero. Tutti i client scaricano le stesse parti, con lo stesso numero di frame.

## 9. Crittografia E2E

### 9.1 Scelta

**libsignal-protocol**: handshake PQXDH e Triple Ratchet, cioè Double Ratchet più il ratchet PQ sparso SPQR.

| Alternativa | Perché no |
|---|---|
| vodozemac 0.12.0 | Verificata da terzi nel 2022 e su crates.io, ma solo X25519: non soddisfa il requisito PQ |
| MLS (OpenMLS) | Richiede un ordine comune delle modifiche al gruppo, difficile con caselle cieche. Da rivalutare per i gruppi |
| Ratchet scritto da noi | Rischio non giustificato |

libsignal ha licenza AGPL-3.0, come questo repository. Signal dichiara che l'uso fuori dai propri prodotti non è supportato, e la libreria non è su crates.io: va fissata a una revisione precisa e isolata dietro un'interfaccia.

**SW-070.** Sessioni senza la componente PQ DEVONO essere rifiutate, all'avvio e dopo. Nella revisione esaminata (v0.110.0) il ratchet SPQR è già obbligatorio, e un test DEVE controllarlo a ogni aggiornamento.

### 9.2 Dimensioni

Il testo in chiaro E2E è sempre di **4096 byte**. Misure su libsignal v0.110.0, 603 messaggi con testo di quella lunghezza:

| Messaggio | Massimo osservato | Disponibile nel blob | Margine |
|---|---:|---:|---:|
| Primo messaggio (PQXDH) | 5857 | 6102 | 245 |
| Messaggio normale | 4202 | 6102 | 1900 |

**SW-071.** Un messaggio cifrato oltre 6102 byte è un errore locale, prima dell'invio. Il test sulla dimensione DEVE girare a ogni aggiornamento di libsignal, perché il margine del primo messaggio è piccolo.

### 9.3 Contenuto

| Offset | Lunghezza | Campo |
|---:|---:|---|
| 0 | 1 | tipo: `1` posta, `2` RESEED, `3` solo conferme, `4` riempimento |
| 1 | 1 | indice del frammento |
| 2 | 1 | numero di frammenti: 1, 2, 4, 8, 16, 32 o 64 |
| 3 | 1 | numero di conferme, 0–8 |
| 4 | 4 | lunghezza totale del messaggio |
| 8 | 16 | `msg_id` casuale |
| 24 | 8 | zero |
| 32 | 128 | fino a 8 `msg_id` confermati |
| 160 | 3936 | dati, poi zeri |

**SW-072.** Il numero di frammenti è arrotondato alla classe superiore, con frammenti di soli zeri. Ogni frammento è un messaggio di ratchet separato e occupa uno slot separato.

Il massimo è 64 × 3936 = 251.904 byte, circa 246 KiB.

**SW-073.** Il riassemblaggio accetta al massimo 8 messaggi incompleti per contatto, controlla `lunghezza ≤ frammenti × 3936` prima di allocare e abbandona i messaggi incompleti dopo 15 giorni.

L'«inoltro» di una mail a un altro contatto è un messaggio nuovo, cifrato da capo. Non riporta `msg_id` né altri identificatori dell'originale.

### 9.4 Che cosa si ottiene davvero

- **Segretezza in avanti.** Le chiavi usate vengono cancellate. Un messaggio non ancora arrivato lascia invece la propria chiave in memoria: libsignal ne conserva fino a 2000.
- **Recupero dopo compromissione.** Richiede che **entrambi** scrivano. Se l'altro non risponde mai, non c'è recupero. La parte PQ è distribuita su più messaggi, quindi recupera più lentamente di quella classica.
- **Indirizzi.** Chi copia il dispositivo ottiene le radici dei giorni ancora leggibili e può riconoscere quegli slot. Il recupero arriva con RESEED, quindi fino a circa 10 giorni dopo.
- **Autenticazione.** In PQXDH l'autenticazione dell'identità resta classica. Il segreto `inv`, scambiato fuori banda e mescolato nelle radici dei flussi, la rafforza anche contro A9, se nessuno lo ha intercettato.

**SW-074.** Le chiavi saltate DEVONO avere un limite, verificato **prima** di derivarle, e scadere dopo 15 giorni. Libsignal ammette salti fino a 25.000: il client DEVE limitarli a 2000.

**SW-075.** Un ripristino da backup DEVE chiudere le sessioni E2E e aprirne di nuove. Il client NON DEVE riprendere un ratchet ripristinato.

**SW-076.** Chiavi e testi in chiaro vengono azzerati quando non servono più. La persistenza locale è cifrata con una chiave derivata dalla passphrase o dal portachiavi del sistema.

## 10. Traffico di copertura

Il client emette frame con due processi di Poisson uguali e indipendenti, uno per gateway. La frequenza non dipende mai dall'attività. A ogni scatto sceglie il tipo, poi un flusso la cui casella sia ammessa per quel gateway (SW-013). Le frequenze sommano i due gateway:

| Tipo | Frequenza media | Al giorno | Contenuto |
|---|---|---:|---|
| Deposito | 1 ogni 180 s | 480 | Un DEPOSIT in coda. Se non c'è, un deposito su un flusso finto |
| Lettura | 1 ogni 45 s | 1920 | FETCH, ACK_DELETE o EPOCH_SYNC |
| Loop | 1 ogni 360 s | 240 | Frame che torna al client stesso |
| **Totale** | 1 ogni 32,7 s | **2640** | **43 MB in salita, 54 MB in discesa** |

**SW-080.** La scelta del tipo e gli istanti di invio NON DEVONO dipendere dalla presenza di posta, dalla coda o dall'uso dell'interfaccia. Nessuna azione dell'utente può causare un invio immediato.

**SW-081.** Ogni gateway invia al client un frame a intervalli fissi, 1,25 volte più spesso della frequenza media di salita: uno ogni 52 s circa. Usa PAD se non ha risposte in attesa. Il margine serve perché ogni richiesta genera una risposta: a parità di frequenza la coda crescerebbe senza limite. La coda aggiunge in media circa 2,6 minuti *(stima)* e ha un massimo di 200 frame per connessione, oltre il quale si scarta il nuovo.

**SW-087.** I frame DIR hanno istanti propri, uguali per tutti i client e fissati dal documento d'epoca. NON DEVONO occupare i posti dei due processi di salita né quelli della discesa.

L'osservatore locale vede così due flussi che non dipendono dall'attività.

**SW-082. Letture finte.** Il client mantiene un numero di flussi arrotondato a 32, 64, 128 o 256. Quelli in eccesso sono finti: li scrive da sé, tramite il mixnet, e li legge come gli altri. Leggere slot casuali mai scritti non basterebbe, perché la casella li riconoscerebbe dall'assenza di posta.

**SW-083.** Il client visita i flussi in ordine casuale a rotazione, senza dare priorità ai contatti veri né a quelli attivi. In ogni flusso legge il prossimo contatore atteso con probabilità 3/4 e uno dei tre successivi con probabilità 1/4. La stessa regola vale per i flussi finti.

**SW-084. Ritardi.** Per ogni mix, il ritardo è esponenziale con media 60 s, scelto dal mittente. Se la somma dei tre supera 600 s si riestraggono tutti. Succede nello 0,3% dei casi.

**SW-085. Loop.** Client e mix inviano loop a sé stessi. Se in un'ora ne torna meno del 70%, il client segnala un possibile attacco e NON DEVE aumentare la frequenza degli invii. La soglia andrà tarata nel simulatore.

**Latenza** *(stima)*. In attesa di spedizione circa 3 minuti, transito medio 3 minuti, poi il destinatario deve arrivare a leggere quel flusso: con 32 flussi, ogni flusso è visitato ogni 30–45 minuti. Un messaggio breve arriva tipicamente in **30–60 minuti**, con entrambi i client online. Un flusso riceve circa 45 letture al giorno, e ogni lettura ritira al massimo un blob: un messaggio da 64 frammenti richiede quindi **due giorni**. Dopo 14 giorni offline, il recupero richiede circa 7 ore.

**SW-086.** Il mittente scrive al massimo 32 slot al giorno per flusso, circa 126 KB. Le altre letture servono per i giorni precedenti e per gli slot vuoti. Oltre quel ritmo il destinatario resterebbe indietro fino alla scadenza dei blob.

Un profilo quattro volte più veloce costa quattro volte la banda. Il profilo è visibile al gateway, quindi i profili DEVONO essere pochi e definiti dal documento d'epoca. La v0.1 ne ha uno.

**Alternativa valutata: PIR.** Il recupero privato di informazioni nasconderebbe alla casella anche quale slot viene letto. Costa calcolo proporzionale a tutto l'archivio per ogni lettura. Da riconsiderare se il simulatore mostrasse che la correlazione tra slot è troppo alta.

## 11. Anti-spam e DoS

Nessun numero di telefono, documento o account. Due meccanismi, entrambi verificati dalla casella prima di scrivere.

### 11.1 Token ciechi

Privacy Pass [RFC9578] tipo `0x0002`, firme cieche RSA a 2048 bit [RFC9474]. Occupa 354 byte. Il contesto di riscatto è `SHA-256("SigyloWire/1/redeem" ‖ slot_day ‖ NodeId della casella)`: ogni token vale in una sola casella e in un solo giorno, quindi il controllo del doppio uso è locale.

**SW-090.** Esiste una sola chiave di emissione al giorno per tutta la rete, pubblicata nel documento d'epoca. Il client rifiuta token firmati con qualunque altra chiave. Una chiave diversa per utente, o per gateway, lo renderebbe tracciabile.

**SW-091.** Ogni client ritira ogni giorno per il giorno dopo la stessa quantità, anche se non la usa. Con `N` caselle: `ceil(1,5 · 480 / N) + 2` token per casella. Se finiscono quelli di una casella, il deposito aspetta.

L'emettitore decide chi può ritirare: con un codice d'invito rilasciato da un utente o da un operatore, oppure con una prova di lavoro più lunga, una volta al giorno. Sa chi ritira i token, ma non può collegarli al loro uso.

### 11.2 Prova di lavoro

Ogni DEPOSIT ha uno spazio per una soluzione Equi-X, legata a `slot_day ‖ NodeId ‖ w ‖ SHA-256(blob)` e quindi non riutilizzabile. La difficoltà è nel documento d'epoca e parte da zero. Se i token venissero falsificati, si alza la difficoltà **senza cambiare formato**.

### 11.3 Limiti

**SW-092.** Per un gateway, «client» significa una connessione TLS: non ha altro modo di riconoscerlo. Ogni connessione parte con **credito zero**, matura un frame alla frequenza del profilo e ne accumula al massimo 60. Il gateway limita le connessioni simultanee e quelle nuove per prefisso IP (/32 IPv4, /56 IPv6), con una quota separata e complessiva per gli indirizzi di uscita Tor. Divide in parti uguali tra le connessioni attive la propria capacità verso i mix L1. Riconnettersi non dà quindi alcun vantaggio.

**SW-094.** Ogni nodo ha un limite di frequenza per collegamento, applicato prima della decapsulazione, e assegna a ogni collegamento in ingresso una quota del pool.

**SW-093.** A pool, insieme anti-replay o archivio pieno si rifiuta il nuovo. Non si espelle mai il vecchio, altrimenti riempiendo un nodo si potrebbero cancellare i messaggi altrui.

Non c'è amplificazione: a ogni frame ne corrisponde al massimo uno della stessa taglia.

### 11.4 Confronto

| Meccanismo | A favore | Contro | v0.1 |
|---|---|---|---|
| Token ciechi RSA | Standard, verificabili da ogni casella, anonimi anche contro un quantistico | Falsificabili da un quantistico. Un emettitore centrale | Sì |
| VOPRF (tipo `0x0001`) | Più piccoli e veloci | Verificabili solo dall'emettitore | No |
| ARC, ACT | Più usi per credenziale | Bozze IETF scadute, fuori dal lavoro attivo | No |
| Prova di lavoro | Nessun emettitore, sicurezza basata su hash | Penalizza i telefoni, favorisce le botnet | Riserva |
| Credenziali PQ | Risolverebbero la falsificabilità | Ricerca recente, vedi §12 | No |
| Deposito in denaro | Costo reale per chi abusa | Tracce di pagamento, esclude persone | No |

**Chi blocca un contatto molesto?** Il destinatario, smettendo di leggere quel flusso. Nessuno sconosciuto può scrivergli, perché non conosce le radici.

## 12. Stato post-quantistico

| Componente | Costruzione | Riservatezza contro chi registra oggi | Resistenza a un quantistico attivo |
|---|---|---|---|
| Contenuto E2E | PQXDH + Triple Ratchet, X25519 + ML-KEM/Kyber | Sì | Autenticazione dell'identità classica, rafforzata da `inv` |
| Slot e blob | SHA-256, HKDF, XChaCha20-Poly1305 | Sì | Sì |
| Strati del mixnet | X-Wing: X25519 + ML-KEM-768 | Sì | Sì |
| Payload a strati | LIONESS con chiavi da X-Wing | Sì | Sì |
| Collegamenti | TLS 1.3, X25519MLKEM768, certificati ML-DSA-65 | Sì | Sì |
| Documento d'epoca | Ed25519 **e** ML-DSA-65 | Non serve | Sì |
| Token: anonimato | RSA cieco | Sì, incondizionato | Sì, incondizionato |
| **Token: non falsificabilità** | RSA cieco | Non serve | **No** |
| Prova di lavoro | Equi-X, basata su hash | Non serve | Sì, con perdita di margine |

L'unica parte non PQ è la falsificabilità dei token. Chi la rompesse potrebbe **fare spam**, non leggere messaggi né identificare persone. La difesa è alzare la prova di lavoro.

Alternative PQ esistono solo come ricerca. MOLE, per esempio, stima 4,3–12 KB per presentazione e gli autori dichiarano mancanti alcune prove [MOLE]. Oltre a non essere mature, non entrano nei 120 byte liberi della cella: adottarle significa un nuovo frame e quindi una versione 2.

## 13. Librerie mature e parti nostre

Versioni lette il 2026-12-29. «Audit» significa verifica indipendente pubblica di cui ho trovato traccia.

| Funzione | Libreria | Stato |
|---|---|---|
| Cifratura dell'header | `chacha20`, `hmac`, `sha2` (RustCrypto) | Composizione *encrypt-then-MAC* classica, da scrivere una volta sola in `sigylowire-crypto` |
| E2E | libsignal v0.110.0, spqr 1.7.1 | In uso in Signal. SPQR ha verifiche formali di parti del codice. Uso esterno non supportato |
| ML-KEM-768 | `libcrux-ml-kem` 0.0.13 | Verificata formalmente, ma pre-1.0 |
| ML-KEM-768, alternativa | `ml-kem` 0.3.7 (RustCrypto) | Usata da `x-wing`. Mai sottoposta ad audit, lo dichiara il README. È la versione scelta con l'MSRV 1.88 del workspace: la 0.3.8 richiede Rust 1.89 |
| X-Wing | `x-wing` 0.1.1 (RustCrypto) | Supera i vettori della bozza 11. Mai sottoposta ad audit. `libcrux-kem` 0.0.12 dichiara la bozza 06: le differenze con la 11 sono editoriali e i vettori sono gli stessi |
| ML-DSA-65 | `libcrux-ml-dsa` 0.0.13, o aws-lc-rs | Usare versioni successive agli avvisi RustSec del 2026 |
| AEAD | `chacha20poly1305` 0.11.0 | Audit NCC Group, senza problemi significativi |
| Curve | `curve25519-dalek` ≥ 5.1.0 | Evitare versioni precedenti: RUSTSEC-2026-0620 |
| TLS | `rustls` ≥ 0.23.46 con aws-lc-rs | Versioni precedenti: RUSTSEC-2026-0349, ritorno allo scambio di chiavi classico |
| RSA cieco | `blind-rsa-signatures` 0.19.0 | Nessun audit trovato |
| Prova di lavoro | `equix` 0.8.2 | Del progetto Tor, licenza LGPL-3.0 |
| LIONESS | `lioness-rs` 0.2.0 | Usata da `sphinx-packet` di Nym. Nessun audit trovato |
| Hash con chiave in LIONESS | `blake2` 0.11.0 (RustCrypto) | Nessun audit trovato |
| HKDF, HMAC, hash | `hkdf` 0.13.0, `hmac` 0.13.0, `sha2` 0.11.3; `sha3` 0.12.0 e `shake` 0.1.0 tramite `x-wing` e `ml-kem` (RustCrypto) | Nessun audit noto |
| Azzeramento, confronti | `zeroize` 1.9.2, `subtle` 2.6.1 | Diffuse |

Nessuna delle librerie per X-Wing, ML-KEM e LIONESS in tabella ha un audit indipendente noto. La verifica formale di `libcrux-ml-kem` riguarda il codice di quella libreria e non lo sostituisce.

**Non scriviamo noi:** KEM, firme, AEAD, hash, KDF, ratchet, TLS, firme cieche, LIONESS, generatore casuale.

**Scriviamo noi, e va revisionato all'esterno:**

1. il codec a strati di §6.2, perché non esiste un crate PQ pronto: `sphinx-packet` 0.8.1 e `nym-outfox` 4.0.0 usano solo X25519;
2. la derivazione degli slot di §7.3;
3. il rinnovo delle radici di §7.4;
4. la pianificazione del traffico di §10.

**SW-100.** L'implementazione di X-Wing DEVE superare i vettori della bozza 11. La bozza non è ancora una RFC: un cambiamento incompatibile richiede una nuova `suite`.

## 14. Casi limite

| Caso | Che cosa succede | Regola |
|---|---|---|
| **Replay** nella stessa epoca | Il tag è già presente: scarto | SW-041 |
| Replay dopo la fine dell'epoca | La chiave non esiste più: scarto | SW-022 |
| Replay verso un altro nodo o con altro prefisso | L'AEAD fallisce | §6.2 |
| Replay dopo un riavvio | Epoche aperte rifiutate | SW-042 |
| Replay di un DEPOSIT in un frame nuovo | Stesso blob: OK senza effetti | §8.1 |
| Blob copiato in un altro slot o giorno | L'AEAD fallisce | §6.6 |
| DEPOSIT in ritardo dopo la cancellazione | Scartato | §8.3 |
| **Orologio** del client sbagliato oltre 120 s | Correzione prima di inviare | SW-028 |
| Orologio del nodo sbagliato | Scarta frame validi, i loop lo rivelano | SW-085 |
| Invio a cavallo dell'epoca o della mezzanotte | Coperto dalle finestre | SW-021, SW-023 |
| Mezzanotte tra cifratura e invio | Lo slot resta quello del giorno in cui è stato cifrato | SW-023 |
| Deposito non confermato entro 12 ore dalla fine di `D` | Nuovo slot nel giorno corrente, stesso `msg_id`: il destinatario elimina il doppione | §9.3 |
| **Frammento** mancante | Attesa, poi abbandono dopo 15 giorni. Il mittente ritrasmette ciò che non è confermato | SW-073 |
| Frammenti fuori ordine o doppi | Indice e `msg_id` li ordinano | §9.3 |
| Lunghezza o numero di frammenti incoerenti | Messaggio scartato | SW-073 |
| Buco nella sequenza di slot | Le letture in avanti lo superano fino a 3 posizioni. Il mittente non supera di oltre 3 il primo slot non confermato da una casella | SW-083 |
| **Partizione:** una casella irraggiungibile | L'altra replica basta | SW-051 |
| Partizione: autorità divise | Senza 4 firme nessun nuovo documento. Dopo circa 3 ore la rete si ferma | SW-024, SW-027 |
| Partizione: gateway isolato o disonesto | Documento vecchio o diverso: scoperto da firme, catena ed EPOCH_SYNC | SW-063 |
| Casella che nega un blob esistente | L'altra replica. Se entrambe mentono, il mittente non riceve conferme e ritrasmette in un altro slot | SW-051 |
| Risposta persa | La richiesta si ripete con frame e SURB nuovi, mai prima di 40 minuti | SW-033 |
| Arresto tra cifratura e invio | Blob e ratchet sono già salvati insieme | SW-052 |
| Ripristino da backup | Sessioni nuove | SW-075 |
| Client offline oltre 14 giorni | I blob sono scaduti. Il mittente vede la mancata conferma | SW-023 |
| RESEED con conferma persa | Il destinatario legge entrambe le varianti | §7.4 |

## 15. Requisiti e test

Ogni test si scrive **prima** del codice che verifica. I vettori deterministici usano orologio e generatore casuale iniettati.

| Test | Requisiti |
|---|---|
| Alice e Bruno, con giorni di lettura diversi, derivano le stesse radici; vettori fissi per `inv`, `ra`, `rb`, `D0` | §7.2 |
| Lunghezze 0, 1, 16383, 16385 e massima: scarto, nessuna allocazione proporzionale | SW-030 |
| Ogni bit dei byte 0–7 invertito, uno alla volta: scarto | SW-030, SW-031 |
| Ogni `kind` su ogni collegamento: accettati solo quelli in tabella | SW-030 |
| `dest` alterato: scarto prima della decapsulazione, contando le chiamate al KEM | SW-032 |
| Epoca ai bordi: `inizio−901`, `inizio−900`, `fine+899`, `fine+900` | SW-020 |
| Per ogni secondo di due epoche: andata e ritorno di 1200 s, con client e nodo sfasati ciascuno di ±120 s in ogni combinazione, sempre accettati | SW-021 |
| Chiave e insieme anti-replay spariscono insieme | SW-022 |
| Chiave di `E+1` installata a nodo attivo: un frame di `E+1` si apre, il replay di un frame di `E` è ancora rifiutato. Chiave di un'epoca chiusa, o seconda chiave per la stessa epoca: rifiutata | SW-022, SW-042 |
| Ritorno dopo 14 giorni: al massimo 14 documenti giornalieri più quello corrente | SW-025 |
| Documento con 3 firme, con una firma PQ mancante, con epoca precedente: rifiutato | SW-024, SW-025 |
| Vettori X-Wing della bozza 11 | SW-100 |
| Bit-flip in `ct`, routing cifrato e tag: errore AEAD, stato invariato | SW-034, SW-040 |
| Bit-flip nel riempimento dell'header: il frame passa, il riempimento in uscita è diverso | SW-035 |
| Bit-flip nel payload di una richiesta al primo hop: l'ultimo scarta e non ricava lo slot | SW-036 |
| Due invii dello stesso blob: nessun blocco di 16 byte in comune oltre al prefisso | SW-033 |
| Campi riservati diversi da zero: REFUSED | SW-037 |
| SURB: andata e ritorno, anche se chi risponde è già nell'epoca successiva; secondo uso scartato; un bit alterato nel payload della risposta: il gateway consegna, il client scarta | SW-038, §6.3, §6.5 |
| Padding: 0, 1, 6101, 6102 byte; 6103 rifiutato; un byte non zero in ogni posizione rifiutato | SW-039 |
| Lo stesso frame da N thread: un solo `Fresh` | SW-041 |
| Insieme pieno: tag noto sempre `Replay`, tag nuovo `Full` | SW-041 |
| Riavvio senza stato: replay rifiutato | SW-042 |
| Frame accettato 5 s dopo l'apertura di `E+1`, riavvio con orologio indietro di 20 s: lo stesso frame è rifiutato, anche in seguito | SW-042 |
| Numero dell'epoca più alta mancante: nessun frame accettato con le vecchie chiavi | SW-042 |
| Ogni causa di scarto produce lo stesso comportamento esterno | SW-043 |
| Chi conosce solo `slot_id` non può depositare; chi conosce solo `WriteCap` non può cancellare | §7.3 |
| Repliche dello stesso messaggio: `slot_id`, chiave e nonce diversi | SW-051 |
| Arresto simulato tra ogni coppia di passi dell'invio: nessun blob diverso nello stesso slot | SW-052 |
| FETCH dopo ACK_DELETE: OK fino a mezzanotte, poi MISS | SW-062 |
| ACK_DELETE su slot mai scritto: OK, memoria invariata | §8.3 |
| Traccia del client con 0 e con 1000 messaggi in coda: stesse distribuzioni di istanti e taglie | SW-080, SW-081, SW-087 |
| Simulazione di 30 giorni con frame DIR: coda di discesa limitata, nessuna risposta persa per coda piena | SW-081, SW-087 |
| Per un singolo slot, la casella vede la stessa distribuzione di richieste e di esiti nei flussi veri e finti. Le differenze sulla storia intera sono il limite L3, da misurare nel simulatore | SW-082, SW-083 |
| Stesso DEPOSIT ripetuto con lo stesso token: OK, un solo blob e un solo token speso | §8.1 |
| Token riusato su un altro slot, di un altro giorno, di un'altra casella o con chiave non pubblicata: REFUSED | SW-090 |
| Sessione senza prekey PQ o senza SPQR: rifiutata | SW-050, SW-070 |
| Dimensione dei messaggi libsignal su almeno 600 scambi: al massimo 6102 | SW-071 |
| Salto di ratchet di 2001: rifiutato senza derivazioni | SW-074 |
| Riassemblaggio con conteggi e lunghezze ostili: nessuna allocazione oltre il limite | SW-073 |
| MAC dell'header alterato, troncato o calcolato con un'altra chiave: scarto prima di decifrare | SW-034 |
| Segno in ogni byte del riempimento: assente nell'uscita del nodo onesto, per j = 1, 2, 3 | SW-035 |
| `delay_ms` 600.000 accettato, 600.001 scartato | SW-044 |
| Header autentico con routing non valido (`cmd` ignoto o di un'altra posizione, ogni byte riservato diverso da zero, ritardo diverso da zero all'edge, `NodeId` diverso da zero nella consegna alla casella): scarto, insieme anti-replay invariato | SW-045 |
| `ct` con una chiave X25519 di ordine basso e header costruito sul segreto che ne risulta: scarto, stato invariato | SW-046 |
| Vettore LIONESS pubblicato e vettore di un frame intero da un'implementazione indipendente: chiavi, routing e payload uguali a ogni hop | §6.2, §6.3 |
| FETCH vuota, poi DEPOSIT: nessun ACK_DELETE, il blob resta | SW-061 |
| 10.000 percorsi casuali su una rete piccola: nessun operatore ripetuto tra i mix, scelta dei mix indipendente dai gateway, nessuna casella raggiunta dal gateway dello stesso operatore | SW-010, SW-011, SW-013 |
| Server TLS che offre solo X25519, o certificato diverso dall'impronta: connessione rifiutata | SW-012 |
| Giorno di slot ai bordi della mezzanotte ± 120 s; scadenza a `slot_day + 15` | SW-023, SW-053 |
| Insieme delle caselle cambiato a metà giorno: posizioni invariate | SW-026 |
| Nessun documento valido: nessun invio. Hash discordante da una casella: gli invii continuano. Due documenti con 4 firme valide per la stessa epoca: nessun invio | SW-027, SW-063 |
| Orologio spostato di 121 s: correzione prima del primo invio, nessun orario nei messaggi | SW-028 |
| Il tipo della richiesta FETCH contiene un solo slot | SW-060 |
| Documento con `total` 257, parti incoerenti o doppie: scartato con memoria limitata | SW-064 |
| Messaggi della stessa classe: stesso numero di frame | SW-072 |
| Ripristino da backup: le sessioni precedenti non cifrano più | SW-075 |
| Controllo con allocatore di test: nessuna chiave nei blocchi liberati | SW-076 |
| 64 frammenti in coda per un contatto: 32 slot il primo giorno, 32 il secondo, e il destinatario simulato li ritira tutti | SW-086 |
| 100.000 ritardi estratti: somma mai oltre 600 s, media coerente | SW-084 |
| Loop bloccati al 50%: avviso, frequenza di invio invariata | SW-085 |
| Quantità di token ritirata identica con 0 e con 1000 messaggi | SW-091 |
| Client oltre la frequenza: scarto senza chiamate al KEM; archivio pieno: i blob esistenti restano | SW-092, SW-093, SW-094 |
| 1000 riconnessioni di fila: nessun frame oltre il credito maturato, gli altri client mantengono la propria quota | SW-092 |
| Stima di 99 client online: avviso visibile | SW-001 |
| Rapporto del simulatore pubblicato con parametri e risultati | SW-002 |
| Fuzzing di frame, cella, documento e contenuto: nessun panic | tutti |

**Come cambia questa specifica.** Una modifica a un numero o a una regola aggiorna nella stessa PR il requisito e il suo test. La revisione avversaria apre finding con gravità, scenario e test di regressione. Un finding si chiude con una modifica, oppure come limite dichiarato in §16.

## 16. Limiti accettati e questioni aperte

### Limiti accettati in v0.1

| | Limite |
|---|---|
| L1 | Nessuna garanzia numerica contro A7 nel lungo periodo, né con pochi utenti |
| L2 | ISP e i due gateway sanno che l'utente usa SigyloWire, da quale IP e quando è online |
| L3 | Una casella può collegare le letture ripetute dello stesso slot vuoto, per un giorno. Se uno slot si riempie e subito dopo inizia la lettura di uno nuovo, più caselle complici possono ipotizzare che siano dello stesso flusso. Anche i flussi finti hanno una storia diversa da quelli veri, perché scrittore e lettore sono la stessa persona |
| L4 | Un contatto può sapere in quale giorno i suoi messaggi sono stati ritirati |
| L5 | Primo e ultimo nodo complici possono confermare un percorso distruggendo il frame |
| L6 | Tre autorità disoneste possono dividere la rete; quattro possono sostituirla |
| L7 | L'emettitore può rifiutare i token, quindi censurare. Non può identificare chi li usa |
| L8 | La non falsificabilità dei token non è PQ |
| L9 | Quasi 100 MB al giorno tra salita e discesa e lavoro continuo: pesante su rete mobile e batteria. Chi resta offline spesso ha meno protezione |

### Questioni aperte

| | Questione | Proposta attuale |
|---|---|---|
| Q1 | Il codec segue Outfox ma non è identico: header riportato a taglia costante, contesto nella derivazione, *encrypt-then-MAC*. La prova non si trasferisce da sola | Domanda per la revisione crittografica esterna, prima di ogni uso reale |
| Q2 | libsignal usa Kyber1024 per impostazione predefinita, con ML-KEM-1024 dietro una feature che dichiara ancora modificabile | Decidere quando si fissa la revisione |
| Q3 | 32 flussi e 60 s di ritardo sono scelte ragionate, non misurate | Simulatore di SW-002 |
| Q4 | Chi gestisce le 5 autorità e l'emettitore | Decisione di progetto, necessaria prima di una rete pubblica |
| Q5 | Codifica binaria del documento d'epoca | RFC separata |

## 17. Riferimenti

- **[OUTFOX]** Outfox: a Postquantum Packet Format for Layered Mixnets. <https://arxiv.org/abs/2412.19937>
- **[LIONESS]** R. Anderson, E. Biham, Two Practical and Provably Secure Block Ciphers: BEAR and LION, FSE 1996. LIONESS è definito al §6. <https://www.cl.cam.ac.uk/archive/rja14/Papers/bear-lion.pdf>
- **[RFC 8439]** ChaCha20 e Poly1305. <https://www.rfc-editor.org/rfc/rfc8439>
- **[RFC 7693]** BLAKE2. <https://www.rfc-editor.org/rfc/rfc7693>
- **[EROR]** Attacco di marcatura al payload di Sphinx e formato alternativo. <https://eprint.iacr.org/2024/020>
- **[LOOPIX]** The Loopix Anonymity System, USENIX Security 2017. <https://arxiv.org/abs/1703.00536>
- **[TRILEMMA]** Anonymity Trilemma: Strong Anonymity, Low Bandwidth Overhead, Low Latency. <https://eprint.iacr.org/2017/954>
- **[MIXMATCH]** MixMatch: Flow Matching for Mixnet Traffic, PoPETs 2024. <https://petsymposium.org/popets/2024/popets-2024-0050.php>
- **[PIGEONHOLE]** Pigeonhole e BACAP, Katzenpost. <https://katzenpost.network/docs/specs/pigeonhole/>
- KEMSphinx, Katzenpost. <https://katzenpost.network/docs/specs/kemsphinx/>
- X-Wing, bozza 11, 23 settembre 2026. <https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/>
- **[RFC10024]** Gruppi ibridi ML-KEM per TLS 1.3. <https://www.rfc-editor.org/rfc/rfc10024>
- **[RFC10049]** Roughtime, sperimentale. <https://www.rfc-editor.org/rfc/rfc10049.html>
- **[RFC9474]** RSA Blind Signatures. <https://www.rfc-editor.org/rfc/rfc9474.html>
- **[RFC9578]** Privacy Pass Issuance Protocols. <https://www.rfc-editor.org/rfc/rfc9578.html>
- ARC, bozza scaduta. <https://datatracker.ietf.org/doc/draft-ietf-privacypass-arc-crypto/>
- ACT, bozza scaduta. <https://datatracker.ietf.org/doc/draft-schlesinger-privacypass-act/>
- **[MOLE]** The post-quantum future of web privacy, Cloudflare. <https://blog.cloudflare.com/vole-mole/>
- Signal, SPQR e Triple Ratchet. <https://signal.org/blog/spqr/>
- libsignal. <https://github.com/signalapp/libsignal>
- Audit di vodozemac, 2022. <https://matrix.org/blog/2022/05/16/independent-public-audit-of-vodozemac-a-native-rust-reference-implementation-of-matrix-end-to-end-encryption/>
- Equi-X nella specifica Tor. <https://spec.torproject.org/hspow-spec/v1-equix.html>
- Avvisi RustSec. <https://rustsec.org/advisories/>
