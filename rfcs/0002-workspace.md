# RFC 0002: workspace Cargo di SigyloWire

| | |
|---|---|
| Stato | Bozza. Sono scritti `sigylowire-core` e, per il percorso di una richiesta, `sigylowire-mix` e `sigylowire-crypto`. Gli altri crate sono solo progettati |
| Data | 2026-12-29 |
| Ambito | Crate, dipendenze, confini `unsafe`, trait e librerie |
| Prevale | La [RFC 0001](0001-sigylowire-v0.1.md) sul protocollo, il codice sulle firme già scritte |

SigyloWire è un protocollo di messaggistica asincrona, simile all'email, che mira a nascondere anche chi scrive a chi e quando. Fin dove ci riesce, e contro chi, lo dicono i §3 e §16 della [RFC 0001](0001-sigylowire-v0.1.md). I messaggi attraversano un **mixnet**, cioè tre nodi che ritardano e rimescolano i frame, e aspettano in **caselle cieche**, che conservano blob cifrati senza conoscere mittente o destinatario. SigyloMail è il client.

Questo documento dice come il codice Rust è diviso e perché. Può servire anche a chi progetta altri protocolli con molta crittografia e poca fiducia nella rete.

**Non è pronto per proteggere persone reali.** Nessuna parte ha avuto un audit indipendente.

## 1. Le decisioni in breve

1. **I domini sono puri.** Formato, regole e macchine a stati non conoscono rete, disco, orologio o librerie crittografiche. Tempo e casualità arrivano come argomenti, quindi un test riproduce qualunque esecuzione.
2. **La crittografia sta dietro porte.** Una porta è un trait dichiarato dal dominio che ne ha bisogno. Un solo crate le implementa con librerie esistenti.
3. **Zero `unsafe` nel nostro codice**, imposto dal compilatore.
4. **I tipi rendono difficili gli errori più gravi**: saltare il controllo anti-replay o chiedere due slot insieme non si può esprimere. Ciò che i tipi non garantiscono spetta ai test.

## 2. Struttura

La forma si chiama *Rosette* e viene da [Sigylo](https://github.com/pietrangelo/Sigylo): domini al centro, adattatori attorno, gusci che collegano soltanto. Le regole complete stanno in [`rosette.md`](../.claude/skills/sigylowire/references/rosette.md) e in CI le controlla [`architecture-guard`](../tools/architecture-guard/src/lib.rs).

```mermaid
flowchart TB
    subgraph gusci
        node[sigylowire-node]
        cli[sigylomail-cli]
    end
    subgraph adattatori
        runtime[sigylowire-runtime]
        crypto[sigylowire-crypto]
    end
    subgraph domini
        mailbox[sigylowire-mailbox]
        mix[sigylowire-mix]
        client[sigylomail-client]
        core[sigylowire-core]
    end
    node --> runtime & crypto
    cli --> runtime & crypto
    runtime --> mailbox & mix & client
    crypto --> mailbox & mix & client
    mailbox & mix & client --> core
```

La freccia va da chi dipende a ciò da cui dipende. Mancano, per leggibilità, le frecce dirette dai livelli esterni verso `core`.

- Un adattatore non dipende da un altro adattatore: `runtime` non sa quale crittografia c'è, e viceversa. Li unisce il guscio.
- `mailbox` non dipende da `mix`: riceve comandi già estratti dal frame. Un errore nel mixnet non entra nella logica delle caselle.

## 3. I crate

| Crate | Ruolo | Responsabilità | Non fa |
|---|---|---|---|
| `sigylowire-core` | dominio | Layout, parsing rigoroso, padding, finestra d'epoca, ingresso del nodo, filtro anti-replay, tipi condivisi | Rete, orologio, cifratura |
| `sigylowire-mix` | dominio | Costruisce e toglie strati, SURB (blocchi di risposta monouso), ritardi, traffico di copertura, scelta del percorso, documento d'epoca | Aprire connessioni, leggere l'ora |
| `sigylowire-mailbox` | dominio | Deposito, lettura, cancellazione a mezzanotte, quote, scadenze, token già spesi | Conoscere mittenti, client o indirizzi IP |
| `sigylomail-client` | dominio | Contatti, slot, flussi veri e finti, frammentazione, stati di invio, archivio cifrato | Parlare con rete o disco |
| `sigylowire-crypto` | adattatore | Implementa le porte crittografiche dei domini | Scegliere percorsi o tempi, salvare su disco |
| `sigylowire-runtime` | adattatore | Trasporto, orologio, archivi; esegue i domini | Decidere regole di protocollo |
| `sigylowire-node` | guscio | Configurazione, avvio, arresto ordinato | Logica |
| `sigylomail-cli` | guscio | Comandi utente, passphrase | Logica |
| `sigylowire-testkit` | strumento | Rete simulata, tempo e casualità deterministici, avversario | Entrare nei binari |

Solo `runtime` è asincrono. `testkit` è un crate separato e non una feature di Cargo: una feature si può attivare per unificazione anche in produzione, e porterebbe con sé un generatore casuale prevedibile.

Nel dominio entrano solo quattro librerie: `thiserror`, `subtle`, `zeroize` e i trait di `rand_core`. Non fanno I/O e non contengono primitive.

Tre confini meritano attenzione.

- **Il ratchet non basta da solo.** L'intestazione dei messaggi Signal contiene in chiaro la chiave di ratchet. La casella la vedrebbe e collegherebbe gli slot di una conversazione. Per questo ogni blob ha un secondo strato di cifratura, con chiave derivata dallo slot.
- **La casella risponde sempre con la stessa forma.** Le varianti di errore dettagliate restano nel processo. Fuori escono solo gli esiti della RFC 0001, §8, tutti della stessa dimensione.
- **La casella non è cieca su tutto.** Vede se uno slot contiene un blob. Il client segue quindi anche flussi finti, che riempie da sé attraverso il mixnet (SW-082). Il recupero privato di informazioni (PIR) nasconderebbe quale slot viene letto, ma è fuori dalla v0.1.

## 4. `unsafe`, chiavi e panic

**Zero `unsafe` nel nostro codice, senza eccezioni nella v0.1.** `unsafe_code = "forbid"` non si può disattivare con un `allow` locale. Non copre però le dipendenze, dove `unsafe` esiste comunque:

| Dove | Motivo |
|---|---|
| Primitive crittografiche | Istruzioni vettoriali |
| `zeroize` | Scritture volatili, che il compilatore non può eliminare |
| `tokio`, `redb` | Runtime asincrono, accesso ai file |
| `aws-lc-rs`, tramite `rustls` | Libreria crittografica in C |

`cargo-deny` ne controlla in CI avvisi di sicurezza, licenze e sorgenti, non l'uso di `unsafe`.

L'unica eccezione prevedibile è bloccare le chiavi in RAM con `mlock`. Se servirà, andrà in un crate dedicato, con un'API sicura e una revisione propria. Il parsing non ne ha bisogno: il frame ha posizioni fisse e bastano `split_first_chunk` e array.

**Chiavi.**

- Un tipo diverso per ogni uso: la chiave dell'header non può finire nella cifratura del payload.
- Nessun derive di `Clone`, `Copy`, `PartialEq` o serde. `Debug` è scritto a mano e non mostra il valore.
- Ogni segreto si azzera alla distruzione. Confronti solo con `subtle`.
- Chiavi e blocchi monouso passano per valore dove il protocollo lo consente: un secondo uso non compila.

`zeroize` non raggiunge le copie lasciate dal compilatore sullo stack, quelle interne alle librerie, lo swap e i dump. Cancellare una riga dal database non garantisce che sparisca da un SSD. Sono limiti dichiarati, non risolti.

**Panic.** `unwrap`, `expect`, `panic!`, indicizzazione diretta e aritmetica non controllata sono errori di lint. Il profilo di release usa `panic = "unwind"`: con `abort` i distruttori che azzerano le chiavi non girano. Ogni stato mutabile appartiene a un solo task, senza `Mutex` condivisi e quindi senza lock tenuti durante un `.await`. Se un task va in panic, `runtime` lo riavvia dallo stato salvato. Per il nodo vale la regola di SW-042: se l'insieme anti-replay non è integro, le epoche già aperte restano chiuse.

## 5. Trait già scritti

Il codice è la fonte. Qui c'è solo la mappa.

| Porta | Definita in | Chi la implementa | Garanzia |
|---|---|---|---|
| `FrameOpener` | [`core`](../crates/sigylowire-core/src/application/ports.rs) | `mix` | Non restituisce nulla se l'header non è autentico |
| `ReplayGuard` | `core` | memoria in `core`, disco in `runtime` | Controlla e inserisce in un'unica operazione |
| `EpochLog` | `core` | `runtime` | Ricorda dopo un riavvio l'epoca più alta mai aperta |
| `EpochKeys` | `core` | `mix` | Una sola chiave privata per epoca |
| `HybridKem` | [`mix`](../crates/sigylowire-mix/src/application/ports.rs) | `crypto` | KEM ibrido X-Wing, già combinato dalla libreria |
| `KeyDerivation` | `mix` | `crypto` | Etichette diverse danno risultati indipendenti |
| `HeaderCipher` | `mix` | `crypto` | Verifica il MAC prima di decifrare |
| `PayloadCipher` | `mix` | `crypto` | Un bit cambiato rende casuale tutto il payload |

**L'ordine all'ingresso è nel tipo.** `open_header` non restituisce le istruzioni di routing, ma un `Opened` che le tiene chiuse. L'unico modo per ottenerle è `accept`, che prima registra il tag nel filtro anti-replay. Dimenticare il controllo non compila.

```rust,ignore
let opened = opener.open_header(&frame)?;        // autentica l'header
let instructions = opened.accept(&mut guard)?;   // rifiuta i replay
let action = opener.open_payload(instructions, &frame)?;
```

Il filtro è un insieme esatto con capienza per epoca. Un filtro di Bloom scarterebbe in silenzio messaggi legittimi. Quando l'insieme è pieno rifiuta il nuovo frame, non dimentica i vecchi.

`KeyDerivation` sta in `mix` perché oggi è l'unico a usarla. Passerà in `core`, dove `rosette.md` già la colloca, quando anche `mailbox` dovrà ricavare gli slot.

## 6. Trait previsti

Non sono ancora codice: le firme possono cambiare quando si scrive il primo test. I tipi semplici non definiti qui sono omessi.

### 6.1 Diritti sugli slot, in `sigylowire-core`

Uno slot è un posto monouso in una casella. Chi deposita e chi cancella rivelano ciascuno un segreto diverso.

```rust
/// Rivelato dal DEPOSIT.
pub struct WriteCap { pub secret: Zeroizing<[u8; 32]>, pub delete_hash: [u8; 32] }
/// Rivelato dall'ACK_DELETE.
pub struct DeleteCap { pub secret: Zeroizing<[u8; 32]>, pub write_hash: [u8; 32] }

/// Slot su cui si può scrivere. Il campo è privato: si ottiene solo da un `WriteCap`.
pub struct WriteSlot(SlotId);
/// Slot che si può cancellare. Si ottiene solo da un `DeleteCap`.
pub struct DeleteSlot(SlotId);
impl WriteSlot { pub fn id(&self) -> &SlotId { &self.0 } }
impl DeleteSlot { pub fn id(&self) -> &SlotId { &self.0 } }

pub trait CapabilitySlot {
    type Slot;
    /// Lo slot a cui questo diritto si riferisce.
    fn slot(&self, kdf: &impl KeyDerivation) -> Self::Slot;
}
```

La casella **ricava** lo slot dal diritto ricevuto, senza un confronto «autorizzato o no»: un segreto errato indica solo un altro slot. L'archivio accetta `WriteSlot` e `DeleteSlot`, quindi chi conosce soltanto uno `SlotId`, come chi legge, non può scrivere o cancellare.

### 6.2 Mixnet, in `sigylowire-mix`

```rust
/// Precede ogni operazione con chiave privata. Un collegamento nuovo parte da credito zero.
pub trait LinkLimiter {
    fn admits(&mut self, now: MonoTime, from: LinkId) -> bool;
}

/// Trattiene i frame e li rilascia. Cambiare strategia non cambia il nodo.
pub trait MixStrategy {
    /// `false` se il pool, o la quota di quel collegamento, è pieno: il frame è scartato.
    fn admit(&mut self, now: MonoTime, from: LinkId, item: Forward) -> bool;
    fn release(&mut self, now: MonoTime, rng: &mut dyn CryptoRng, out: &mut Vec<Forward>);
    fn next_deadline(&self) -> Option<MonoTime>;
}

/// Senza posta in coda, `Deposit` scrive un flusso finto.
pub enum Emission { Deposit, Read, Loop }

/// Un'istanza per gateway. La firma non espone lo stato della coda.
/// Che i tempi non ne dipendano lo verifica il test di SW-080.
pub trait CoverSchedule {
    fn next(&mut self, now: MonoTime, rng: &mut dyn CryptoRng) -> (MonoTime, Emission);
}

/// Sceglie i tre mix. Non riceve né gateway né casella: se la scelta ne dipendesse,
/// la casella potrebbe ricavare i gateway del client (SW-010).
pub trait MixSelector<K> {
    fn select(&self, epoch: Epoch, rng: &mut dyn CryptoRng) -> Option<[MixHop<K>; 3]>;
}

/// Una sola autorità: valida solo se lo sono entrambe le sue firme, classica e post-quantistica.
/// Chi chiama conta le autorità **distinte**: ne servono 4 su 5 (SW-024).
pub trait SignatureVerifier {
    fn verify(&self, authority: AuthorityId, context: &'static [u8], message: &[u8], signature: &[u8]) -> Result<(), AuthenticationFailed>;
}
```

Qui la firma stessa è una difesa: ciò che un componente non deve sapere non compare tra i suoi argomenti. Riduce gli errori, non li esclude: un'implementazione può sempre conservare un riferimento di troppo.

### 6.3 Casella, in `sigylowire-mailbox`

```rust
/// I primi tre rispondono OK, gli altri REFUSED. Solo `Stored` consuma il token.
pub enum Deposited { Stored, AlreadyStored, Deleted, SlotTaken, TokenSpent, Full }

/// Ogni metodo è una transazione, durevole quando ritorna.
pub trait MailboxStore {
    type Error: core::error::Error;
    /// Spende il token e scrive il blob insieme: mai uno senza l'altro.
    /// Fino a mezzanotte uno slot da cancellare risulta ancora occupato: `Deleted` solo dopo.
    fn deposit(&mut self, today: SlotDay, spend: Nullifier, slot: WriteSlot, blob: Blob, expires: SlotDay)
        -> Result<Deposited, Self::Error>;
    /// Non cancella: la risposta può perdersi sulla via del ritorno.
    fn read(&self, slot: &SlotId, today: SlotDay) -> Result<Option<Blob>, Self::Error>;
    /// Il blob resta leggibile fino a mezzanotte UTC, poi resta un segno fino alla scadenza.
    /// Su uno slot mai scritto non salva nulla e riporta lo stesso esito.
    fn delete_from_tomorrow(&mut self, slot: &DeleteSlot, today: SlotDay) -> Result<(), Self::Error>;
    /// Libera lo spazio di ciò che è scaduto. Restituisce quanti slot ha rimosso.
    fn purge(&mut self, today: SlotDay) -> Result<u64, Self::Error>;
}

/// Limiti per nodo e giorno. Per utente non esistono: il nodo non ne vede.
pub trait QuotaPolicy {
    fn admits(&self, stored: u64, deposited_today: u64) -> bool;
}

/// Credenziale anonima, valida per una casella e un giorno. Resta solo un identificativo monouso.
pub trait TokenVerifier {
    fn verify(&self, mailbox: NodeId, day: SlotDay, token: &Token) -> Result<Nullifier, AuthenticationFailed>;
}

/// Riserva contro lo spam: la difficoltà parte da zero e la fissa il documento d'epoca.
pub trait WorkVerifier {
    fn verify(&self, challenge: &WorkChallenge, effort: u32, proof: &WorkProof) -> bool;
}
```

Una cancellazione immediata direbbe a chi ha scritto lo slot a che ora la posta è stata ritirata (SW-062). `read` e `deposit` ricevono il giorno corrente, quindi l'effetto a mezzanotte non dipende da quando gira `purge`.

### 6.4 Client, in `sigylomail-client`

```rust
/// Slot di un flusso per un solo giorno.
pub trait SlotChain: Sized {
    /// Seme segreto con cui si scelgono le due caselle del messaggio `index`.
    fn placement(&self, kdf: &impl KeyDerivation, index: u32) -> Result<PlacementSeed, SuiteFailure>;
    /// Diritti e chiave del blob per il messaggio `index` in quella casella.
    /// Due slot non sono collegabili, nemmeno tra le repliche dello stesso messaggio.
    fn slot(&self, kdf: &impl KeyDerivation, index: u32, mailbox: NodeId) -> Result<SlotSecrets, SuiteFailure>;
    /// Il giorno precedente resta valido finché serve, poi si distrugge a parte (SW-053).
    fn next_day(&self, kdf: &impl KeyDerivation) -> Result<Self, SuiteFailure>;
    /// Nuova radice dal giorno di attivazione del RESEED, con i 32 byte ricevuti (RFC 0001, §7.4).
    fn reseed(&self, kdf: &impl KeyDerivation, fresh: Zeroizing<[u8; 32]>) -> Result<Self, SuiteFailure>;
}
pub struct SlotSecrets { pub write: WriteCap, pub delete: DeleteCap, pub blob: BlobKey }

/// La chiave è monouso. `seal` mescola anche casualità fresca.
pub trait BlobCipher {
    fn seal(&self, key: BlobKey, ad: &[u8], blob: &mut Blob, rng: &mut dyn CryptoRng) -> Result<(), SuiteFailure>;
    fn open(&self, key: BlobKey, ad: &[u8], blob: &mut Blob) -> Result<(), AuthenticationFailed>;
}

/// Primo contatto con un destinatario offline.
pub trait RatchetAccount {
    type Session: Ratchet;
    fn publish(&mut self, now: UnixTime, rng: &mut dyn CryptoRng) -> PrekeyBundle;
    fn outbound(&self, peer: &PrekeyBundle, now: UnixTime, rng: &mut dyn CryptoRng)
        -> Result<Self::Session, RatchetError>;
    fn inbound(&mut self, first: &Envelope, rng: &mut dyn CryptoRng)
        -> Result<(Self::Session, Zeroizing<Vec<u8>>), RatchetError>;
}
pub trait Ratchet: Sized {
    fn encrypt(&mut self, plaintext: &[u8], now: UnixTime, rng: &mut dyn CryptoRng)
        -> Result<Envelope, RatchetError>;
    /// In caso di errore lo stato resta invariato. L'ora fa scadere le chiavi saltate (SW-074).
    fn decrypt(&mut self, envelope: &Envelope, now: UnixTime, rng: &mut dyn CryptoRng)
        -> Result<Zeroizing<Vec<u8>>, RatchetError>;
    fn export(&self) -> Zeroizing<Vec<u8>>;
    fn import(state: &[u8]) -> Result<Self, RatchetError>;
}

/// Ritiro dei token: chi emette firma alla cieca.
/// `finish` rifiuta una chiave diversa da quella del documento d'epoca (SW-090).
pub trait TokenRequester {
    type Pending;
    fn request(&self, mailbox: NodeId, day: SlotDay, rng: &mut dyn CryptoRng) -> (Self::Pending, Vec<u8>);
    fn finish(&self, pending: Self::Pending, response: &[u8]) -> Result<Token, AuthenticationFailed>;
}
pub trait WorkSolver {
    fn solve(&self, challenge: &WorkChallenge, effort: u32, rng: &mut dyn CryptoRng) -> WorkProof;
}

/// L'archivio riceve solo `RowKey` (un HMAC) e `SealedRow` (cifrata e riempita).
pub trait ClientStore {
    type Error: core::error::Error;
    type Tx<'a>: StoreTx<Error = Self::Error> where Self: 'a;
    fn get(&self, table: Table, key: &RowKey) -> Result<Option<SealedRow>, Self::Error>;
    fn begin(&mut self) -> Result<Self::Tx<'_>, Self::Error>;
}
/// Senza `commit` non resta nulla.
pub trait StoreTx {
    type Error;
    fn put(&mut self, table: Table, key: RowKey, row: SealedRow) -> Result<(), Self::Error>;
    fn delete(&mut self, table: Table, key: &RowKey) -> Result<(), Self::Error>;
    fn commit(self) -> Result<(), Self::Error>;
}
/// Chiave dell'archivio, ricavata da una passphrase.
pub trait KeyVault {
    type Error: core::error::Error;
    fn unlock(&self, passphrase: Zeroizing<String>) -> Result<StoreKey, Self::Error>;
}

/// Un solo slot per richiesta. `FlowId` è un indice locale e non dice se il flusso è finto.
pub enum Read {
    Fetch { flow: FlowId, at: SlotRef, slot: SlotId },
    AckDelete { at: SlotRef, cap: DeleteCap },
    EpochSync { mailbox: NodeId },
}
pub struct SlotRef { pub day: SlotDay, pub index: u32, pub mailbox: NodeId }

pub trait ReadPlanner {
    /// Restituisce sempre una lettura, mai «niente da fare». La casella non è mai
    /// dello stesso operatore del gateway (SW-013).
    fn next(&mut self, gateway: NodeId, today: SlotDay, now: MonoTime, rng: &mut dyn CryptoRng) -> Read;
    /// Unico modo per accodare gli ACK_DELETE: uno per replica, con ritardi indipendenti.
    /// Si chiama solo dopo aver aperto il blob e concluso il salvataggio.
    fn opened(&mut self, flow: FlowId, replicas: [SlotRef; 2], now: MonoTime, rng: &mut dyn CryptoRng);
}
```

- **Salvataggio.** Stato del ratchet, indice di slot e messaggio in uscita si salvano nella stessa transazione, prima dell'invio (SW-052).
- **ACK_DELETE.** Parte solo dopo un blob aperto, su flussi veri e finti (SW-061). Dopo una lettura vuota potrebbe cancellare un blob arrivato nel frattempo. Se il salvataggio fallisce, il client sospende tutto il traffico, come se fosse offline: un ACK_DELETE mancante rivelerebbe quali flussi sono veri. Questa sospensione è una proposta: la RFC 0001 non la prevede ancora, e il gateway la vede.
- **Flussi finti.** La somiglianza con quelli veri è approssimata. Una casella che osserva a lungo può ricavarne un indizio statistico: è il limite L3 della RFC 0001.

### 6.5 I/O, in `sigylowire-runtime`

```rust
pub trait Clock: Send + Sync {
    /// Tempo monotono: ritardi e scadenze.
    fn mono(&self) -> MonoTime;
    /// Ora UTC: epoca, giorno di slot, scadenza delle chiavi pubblicate.
    fn unix(&self) -> UnixTime;
    fn sleep_until(&self, deadline: MonoTime) -> impl Future<Output = ()> + Send;
}

/// Un client non è un nodo: il gateway lo conosce solo come connessione (SW-092).
pub enum Peer { Node(NodeId), Client(LinkId) }

/// Un client apre collegamenti solo verso i propri gateway. Le richieste a una casella
/// passano dal mixnet, da un gateway di un altro operatore (SW-013).
/// `WireFrame` ha un'unica dimensione: un messaggio più corto non è esprimibile.
pub trait FrameTransport: Send + Sync {
    type Error: core::error::Error + Send + Sync + 'static;
    fn send(&self, to: Peer, frame: WireFrame) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn recv(&self) -> impl Future<Output = Result<(LinkId, WireFrame), Self::Error>> + Send;
}
```

Per la casualità si usa direttamente `rand_core::CryptoRng`: un trait nostro aggiungerebbe solo un adattatore. In produzione l'implementazione è il generatore del sistema, nei test un ChaCha con seme fisso.

## 7. Librerie

Versioni lette il 2026-12-29. Le ragioni crittografiche e lo stato delle verifiche sono nella RFC 0001, §13.

| Uso | Scelta | Alternativa scartata |
|---|---|---|
| KEM ibrido | `x-wing` 0.1.1, **mai sottoposto ad audit** | `libcrux-kem` 0.0.12: dichiara una bozza precedente |
| Header | `chacha20` 0.10.2, `hmac` 0.13.0 | `chacha20poly1305`: il suo tag non impegna la chiave, e il formato a strati lo richiede |
| Payload | `lioness-rs` 0.2.0, `blake2` 0.11.0 | |
| Derivazione | `hkdf` 0.13.0, `sha2` 0.11.3 | `blake3`: non serve la velocità |
| Blob | `chacha20poly1305` 0.11.0 | `aes-gcm`: senza supporto hardware il tempo costante è più difficile |
| Firme | `libcrux-ml-dsa` 0.0.13 con `ed25519-dalek` 3.0.0 | solo Ed25519: non è post-quantistica |
| Ratchet | `libsignal-protocol` v0.110.0, come da RFC 0001, §9.1; dipendenza da confermare (§10) | `vodozemac` 0.12.0: solo X25519 |
| Token | `blind-rsa-signatures` 0.19.0 | `voprf`: chi verifica deve avere la chiave segreta di emissione |
| Prova di lavoro | `equix` 0.8.2, senza la feature `compiler` | la feature predefinita `compiler`: genera codice macchina durante l'esecuzione |
| Collegamenti | `rustls` 0.23.49 con `aws-lc-rs`, `tokio-rustls` 0.26.6 | `quinn`: più superficie d'attacco del necessario |
| Archivio | `redb` 5.0.1 | `rusqlite`: porta SQLite, scritto in C |
| Segreti | `zeroize` 1.9.2, `subtle` 2.6.1 | |

Le primitive compaiono solo in `crypto`, dietro le porte. `rustls` sta in `runtime`, con il trasporto.

**Che cosa resta rischioso.**

- **Il codec a strati è nostro.** Usa solo primitive esistenti e segue da vicino il formato [Outfox](https://arxiv.org/abs/2412.19937), perché non abbiamo trovato un crate post-quantistico pronto. Va revisionato da un crittografo esterno prima di ogni uso reale.
- **`libsignal` non è pensato per terzi.** Signal dichiara che l'uso esterno non è supportato. Non è su crates.io: andrebbe fissato a una revisione git e tenuto dietro il trait `Ratchet`.
- **I token sono classici.** Un avversario quantistico potrebbe falsificarli e fare spam, non risalire a chi li ha ottenuti.

**Effetti sulla configurazione.** Il workspace dichiara Rust 1.88, ma `redb` 5.0.1 richiede 1.90 ed `equix` 0.8.2 richiede 1.92: la versione minima andrà alzata. Oggi `deny.toml` rifiuta la licenza LGPL-3.0 di `equix` e la sorgente git di `libsignal`: ogni eccezione entrerà con la modifica che aggiunge la libreria.

## 8. Test

Il test fallisce prima che esista il codice. I requisiti `SW-nnn` e i loro test sono nella RFC 0001, §15. Dal più rapido:

1. **Vettori**, ufficiali per le primitive e congelati per il nostro formato.
2. **Casi ostili**: andata e ritorno, troncamento, ogni bit invertito, replay, ordine casuale.
3. **Domini con doppi deterministici**, senza librerie crittografiche. Le librerie vere si provano nell'adattatore.
4. **Compilazione negativa**: riusare una chiave o un SURB non deve compilare.
5. **Simulazione** di client, mix e caselle in un solo processo, con tempo e casualità iniettati. Un seme riproduce l'intera esecuzione.
6. **Fuzzing** di parsing, apertura degli strati e riassemblaggio.

I primi tre esistono già per una parte del codice. Gli altri sono previsti. Ogni attacco trovato in revisione diventa un test permanente.

## 9. Ordine di lavoro

| | Passo | Stato |
|---|---|---|
| 1 | `core`: frame, padding, epoche, anti-replay | fatto |
| 2 | `mix` e `crypto`: strati di una richiesta | fatto |
| 3 | `mix`: SURB, ritardi, copertura; `testkit` | da fare |
| 4 | `mailbox` con archivio in memoria, poi `redb` in `runtime` | da fare |
| 5 | `client` con ratchet e archivio cifrato | da fare |
| 6 | `runtime` completo, `node` e `cli` | da fare |

Dopo il passo 4 la simulazione potrà coprire il percorso DEPOSIT, FETCH, ACK_DELETE.

## 10. Questioni aperte

- Confermare `libsignal` prima di aggiungerlo, con i limiti del §7.
- Portare nella RFC 0001, o scartare, la sospensione del traffico quando il salvataggio fallisce (§6.4).
- Nessun crate copre l'emettitore dei token e le cinque autorità che firmano il documento d'epoca. Nei test li simulerà `testkit`. Per una rete pubblica servono due servizi separati, e va deciso chi li gestisce.
- La codifica binaria del documento d'epoca richiede una RFC propria.
