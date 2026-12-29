# Vocabolario del dominio

Un termine, un tipo, un proprietario. Nel codice si usa il nome nella prima colonna, senza sinonimi. La specifica prevale su questa pagina.

| Termine | Significato | Invariante | Crate |
|---|---|---|---|
| `Frame` | Unità trasmessa: prefisso, routing opaco, body | dimensione identica per ogni comando | `sigylowire-core` |
| `Epoch` | Intervallo di validità di chiavi e slot | la finestra accettata non torna mai indietro | `sigylowire-core` |
| `ReplayTag` | Impronta di un frame per un solo hop | derivata dal segreto dell'hop, mai nel frame | `sigylowire-core` |
| `ReplayGuard` | Memoria dei tag accettati | controllo e inserimento in un'unica operazione | porta in `core`, persistenza in `sigylowire-mailbox` |
| `FrameOpener` | Porta che autentica e apre uno strato | non restituisce nulla se il MAC è errato | porta in `core`, implementata da `sigylowire-mix` |
| `Action` | Esito dell'apertura: `Forward` o `Deliver` | un nodo intermedio non vede padding né comando | `sigylowire-core` |
| `Slot` | Posto monouso in una casella | non collegabile ad altri slot dello stesso client | `sigylowire-mailbox` |
| `WriteCapability`, `ReadCapability` | Diritto di depositare, diritto di ritirare | tipi distinti: la prima non permette la seconda | `sigylowire-crypto` |
| `Cell` | Contenuto cifrato di uno slot | opaco per la casella | `sigylowire-mailbox` |
| SURB | Percorso di ritorno monouso | mai riusato | `sigylowire-mix` |
| Lettura finta | FETCH senza posta attesa | indistinguibile da una vera, ACK compreso | `sigylomail-client` |

## Comandi

| Comando | Fa | Non deve rivelare |
|---|---|---|
| DEPOSIT | scrive una cella in uno slot | mittente, IP |
| FETCH | legge un solo slot per richiesta | se c'era posta attesa, quali slot sono dello stesso client |
| ACK | segue ogni lettura, vera o finta | quali letture erano vere |
| EPOCH_SYNC | allinea l'epoca | l'identità del client, tramite un'epoca servita solo a lui |

## Confini tra contesti

- **Trasporto** (`core`, `mix`) non conosce conversazioni.
- **Casella** (`mailbox`) conosce slot e celle, non utenti.
- **Conversazione** (`client`) conosce i contatti e non li espone mai agli altri due.

Un tipo che attraversa un confine portando con sé conoscenza dell'altro lato è un difetto di progetto, anche se compila.
