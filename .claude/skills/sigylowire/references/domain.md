# Vocabolario del dominio

Un termine, un tipo, un proprietario. Nel codice si usa il nome nella prima colonna, senza sinonimi. La specifica prevale su questa pagina.

Se una riga nomina più crate, il primo è il proprietario; gli altri implementano o usano il termine, come indicato.

| Termine | Significato | Invariante | Crate |
|---|---|---|---|
| `Frame` | Unità trasmessa: prefisso, routing opaco, body | dimensione identica per ogni comando | `sigylowire-core` |
| `Epoch` | Epoca del mixnet: validità delle chiavi dei nodi e dei tag di replay | la finestra accettata non torna mai indietro | `sigylowire-core` |
| `SlotDay` | Periodo da cui si derivano gli slot | mai scambiabile con `Epoch` | `sigylowire-core` |
| `ReplayTag` | Impronta di un frame per un solo hop | derivata dal segreto dell'hop, mai nel frame | `sigylowire-core` |
| `ReplayGuard` | Memoria dei tag accettati | controllo e inserimento in un'unica operazione | porta in `sigylowire-core`, persistenza in `sigylowire-runtime` |
| `FrameOpener` | Porta che autentica e apre uno strato | non restituisce nulla se il MAC è errato | porta in `sigylowire-core`, realizzata da `sigylowire-mix` tramite le porte crittografiche che `sigylowire-crypto` implementa |
| `KeyDerivation` | Porta per derivare chiavi e impronte: HKDF e SHA-256 | stessi ingressi, stesso risultato; etichette diverse danno risultati indipendenti | porta in `sigylowire-core`, implementata da `sigylowire-crypto` |
| `Action` | Esito dell'apertura: `Forward` o `Deliver` | un nodo intermedio non vede padding né comando | `sigylowire-core` |
| `SlotId` | Nome di un posto monouso in una casella | non collegabile ad altri slot dello stesso client | tipo in `sigylowire-core`, vita dello slot in `sigylowire-mailbox` |
| `SlotChain` | Derivazione degli slot da un segreto condiviso | nessuno slot rivela il successivo | `sigylomail-client` |
| `WriteCap`, `DeleteCap` | Diritto di depositare, diritto di cancellare | tipi distinti; la lettura non ne richiede una, FETCH mostra solo lo `SlotId` | `sigylowire-core` |
| `Blob` | Contenuto cifrato di uno slot | dimensione fissa, opaco per la casella | `sigylowire-core` |
| Cella | Payload del frame, consegnato all'ultimo hop | contiene un comando a offset fissi | `sigylowire-core` |
| SURB | Percorso di ritorno monouso | mai riusato | `sigylowire-mix` |
| `Edge` | Nodo che fa insieme da gateway e da casella | una richiesta entra da un operatore diverso da quello della casella (SW-013) | `sigylowire-node` |
| Flusso | Sequenza di slot in una sola direzione tra due contatti | mai visibile in rete | `sigylomail-client` |
| Flusso finto | Flusso che il client scrive e legge da sé | per la casella è identico a uno vero, cancellazioni comprese (SW-082) | `sigylomail-client` |

## Comandi

| Comando | Fa | Non deve rivelare |
|---|---|---|
| DEPOSIT | scrive un `Blob` in uno slot | mittente, IP |
| FETCH | legge un solo slot per richiesta | se c'era posta attesa, quali slot sono dello stesso client |
| ACK_DELETE | cancella uno slot dopo che il suo `Blob` è stato aperto, su flussi veri e finti (SW-061); ha effetto a mezzanotte UTC (SW-062) | quali flussi sono veri, a che ora la posta è stata ritirata |
| EPOCH_SYNC | allinea l'epoca | l'identità del client, tramite un'epoca servita solo a lui |

## Confini tra contesti

- **Trasporto** (`core`, `mix`) non conosce conversazioni.
- **Casella** (`mailbox`) conosce slot e blob, non utenti.
- **Conversazione** (`client`) conosce i contatti e non li espone mai agli altri due.

Un tipo che attraversa un confine portando con sé conoscenza dell'altro lato è un difetto di progetto, anche se compila.
