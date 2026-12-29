---
name: sigylowire
description: Scrivere o modificare codice Rust di SigyloWire e SigyloMail. Usala quando il lavoro tocca un crate `sigylowire-*` o `sigylomail-*`, il frame, slot, epoche, anti-replay, ratchet, mixnet, FETCH/DEPOSIT/ACK_DELETE/EPOCH_SYNC, chiavi, crittografia post-quantistica o errori di rete.
---

# Scrivere SigyloWire

- **Prima di scrivere:** cerca il concetto nel [glossario](references/domain.md) e poi nel codice (`rg 'pub (struct|enum|trait|fn)' crates/`). Se esiste, estendi il proprietario.
- **Dove metterlo:** scegli crate e anello con la [Rosette](references/rosette.md).
- **Ciclo interno:** segui [`sigylowire-slice`](../sigylowire-slice/SKILL.md).
- **Prima di consegnare:** confronta il diff con le [trappole](references/traps.md).

> **Stato:** pre-alpha, nessun audit. La fonte è la [RFC 0001](../../../rfcs/0001-sigylowire-v0.1.md): i requisiti `SW-nnn` citati qui stanno lì, con il loro test.

## Scrivi così

| Scrivi | Non scrivere | Perché |
|---|---|---|
| `struct Epoch(u32)`, `struct SlotDay(u32)`, `struct SlotId([u8; N])` | `u32`, `[u8; 32]` nudi nelle firme | due valori diversi non si scambiano per errore |
| `Frame::parse(&[u8]) -> Result<Frame, _>`, poi solo `Frame` | validazioni ripetute più avanti | ciò che è stato letto è già valido |
| `fn accept(&mut self, now: Epoch, ..)` | `SystemTime::now()` nel dominio | tempo deterministico nei test |
| `rng: &mut impl CryptoRng` come argomento | `rand::rng()` dentro una funzione | RNG isolato e sostituibile |
| costanti nel modulo `layout` | dimensioni sparse nel codice | la specifica cambia in un solo punto |
| `WriteCap` e `DeleteCap` | un'unica `SlotKey` | un diritto non si usa al posto dell'altro |
| `enum Action { Forward { .. }, Deliver { .. } }` | `Option` e flag booleani | stati impossibili non rappresentabili |
| porta nel dominio (`trait FrameOpener`) | libreria crittografica usata dal dominio | il dominio si prova senza crittografia vera |
| `subtle::ConstantTimeEq` su tag e segreti | `==` | il tempo di confronto non rivela byte |
| `Zeroizing<[u8; N]>` o `ZeroizeOnDrop`, `Debug` manuale oscurato | `#[derive(Clone, Debug, PartialEq)]` su una chiave | nessuna copia, nessun log |
| `?` con errori `thiserror` | `.unwrap()`, `.expect()`, `xs[i]` su dati ricevuti | un frame ostile non ferma il nodo |
| errore dettagliato all'interno, un solo esito in rete | codice d'errore per causa | gli errori non sono un oracolo |
| `let Some(x) = y else { return .. }` | `match` a due rami annidati | il caso normale resta a sinistra |

## Ordine d'ingresso in un nodo

```text
parse → finestra d'epoca → autenticazione → replay → (solo Deliver) body → unpadding → comando
```

L'ordine è una proprietà di sicurezza: registrare un tag prima di autenticare lascia avvelenare il filtro, controllare il padding prima crea un oracolo. [`examples/ingress.rs`](examples/ingress.rs) lo mostra in codice compilato e testato.

## Confini

- I domini seguono la [Rosette](references/rosette.md). Anche `sigylowire-crypto` è sincrono e senza I/O: async, orologio e rete stanno solo in `sigylowire-runtime`.
- Ogni crate dichiara `#![forbid(unsafe_code)]`. Un'eccezione va isolata e motivata nel design.
- L'RNG deterministico sta in `sigylowire-testkit`, solo come dev-dependency e mai dietro una feature.
- I profili usano `panic = "unwind"`: con `abort` i `Drop` non azzerano le chiavi.

## Post-quantistico

- Un segreto condiviso nasce da uno scambio ibrido, classico e PQ insieme, con il combinatore indicato dalla specifica. Mai due segreti concatenati a mano.
- Se la parte PQ manca o fallisce, l'operazione fallisce. Non esiste un ripiego solo classico.
- Handshake, ratchet, strati di routing, firme e credenziali si valutano uno per uno: coprirne uno non copre gli altri.
- Chiavi e ciphertext PQ occupano centinaia o migliaia di byte: ogni cambio di suite passa da `layout`.

## Usa ciò che esiste

| Serve | Usa | Non scrivere |
|---|---|---|
| Handshake e ratchet post-quantistici | `libsignal-protocol` (PQXDH, Triple Ratchet) | un ratchet |
| KEM ibrido per strato | X-Wing da un crate esistente | una combinazione di segreti |
| Pacchetti a strati | il codec della specifica, scritto una volta sola perché non esiste un crate PQ maturo | varianti locali del formato |
| Confronti e azzeramento | `subtle`, `zeroize` | cicli XOR, `fill(0)` |
| Sorgente casuale | trait `rand_core::CryptoRng` | un trait nostro |

Versioni, audit e parti che scriviamo noi: §13 della specifica. Prima di aggiungere una libreria controlla versione, manutenzione e audit oggi, non a memoria.

## Dove leggere poi

| Serve | Leggi |
|---|---|
| Formato, comandi, requisiti `SW-nnn` e loro test | [RFC 0001](../../../rfcs/0001-sigylowire-v0.1.md) |
| Termini, invarianti, crate proprietario | [`references/domain.md`](references/domain.md) |
| Anelli, ruoli dei crate, porte | [`references/rosette.md`](references/rosette.md) |
| Perché una forma ovvia è pericolosa, e il test che la blocca | [`references/traps.md`](references/traps.md) |
| Forma di un modulo di dominio con i suoi test | [`examples/ingress.rs`](examples/ingress.rs) |
