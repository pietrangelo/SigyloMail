# Rosette

La forma del codice, ripresa da [Sigylo](https://github.com/pietrangelo/Sigylo). Ogni contesto è un petalo: un dominio puro a due anelli. Il mondo esterno sta negli adattatori, e i gusci si limitano a collegare.

```text
guscio ──► adattatori ──► application ──► core
  └────────────────────────────▲
```

Le dipendenze vanno solo verso il centro.

## Anelli di un dominio

| Anello | Contiene | Non contiene |
|---|---|---|
| `src/core/` | valori immutabili, formato, regole deterministiche | porte, casi d'uso, qualsiasi `use crate::application` |
| `src/application/` | casi d'uso, porte (`ports.rs`), doppi di test (`fakes.rs`) | librerie concrete |
| `src/lib.rs` | `#![forbid(unsafe_code)]`, i due moduli, le riesportazioni | logica |

`core` qui è un anello, da non confondere con il crate `sigylowire-core`.

In nessuno dei due anelli entrano `std::{fs, net, io, process, env, thread, time, os, path}`, `println!`, `dbg!`, `include!` o `env!`. Tempo e casualità arrivano come argomenti o da una porta.

## Ruoli dei crate

Ogni crate dichiara il proprio ruolo nel manifest:

```toml
[package.metadata.rosette]
role = "domain" # oppure "adapters", "shell", "tool"
```

| Ruolo | Può dipendere da | Crate |
|---|---|---|
| `domain` | altri domini, `zeroize`, più i puri `thiserror`, `subtle`, `rand_core` | `sigylowire-core`, `sigylowire-mix`, `sigylowire-mailbox`, `sigylomail-client` |
| `adapters` | domini e librerie, mai altri adattatori o gusci | `sigylowire-crypto`, `sigylowire-runtime` |
| `shell` | tutto, ma si limita a collegare | `sigylowire-node`, `sigylomail-cli` |
| `tool` | ciò che serve | `sigylowire-testkit` |

In Sigylo il dominio ammette solo `zeroize`. Le altre tre librerie sono un'estensione di questo progetto: non fanno I/O e non contengono primitive.

## Porte

- La porta sta nel dominio che ne ha bisogno e parla con i suoi tipi. Non nomina la libreria.
- L'adattatore la implementa. Il guscio sceglie quale adattatore usare.
- Il commento della porta dice cosa deve garantire chi la implementa, per esempio «non restituisce mai testo non autenticato».
- Un dominio si prova con doppi deterministici, senza librerie crittografiche. Le librerie vere si provano nei test dell'adattatore.

## Stato

`tools/architecture-guard` controlla in CI ruoli, dipendenze, anelli e purezza dei domini. Ripete la tabella dei ruoli in `CRATES` (`src/manifest.rs`): un crate nuovo si aggiunge qui e lì, altrimenti il controllo fallisce. In locale: `cargo run --locked -p architecture-guard`. Ciò che non vede è scritto in testa al suo `src/lib.rs`.

Resta un vuoto: i test di `sigylowire-core` con un AEAD vero stanno nella sua `tests/`, finché non esiste un crate adattatore che li ospiti.
