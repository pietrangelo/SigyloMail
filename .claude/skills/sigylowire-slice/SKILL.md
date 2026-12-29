---
name: sigylowire-slice
description: Portare un comportamento di SigyloWire o SigyloMail dal test alla pull request con TDD. Usala per una nuova funzionalità, la correzione di un bug, un test di regressione o un refactoring nei crate del workspace.
---

# Uno slice alla volta

Uno slice è un comportamento osservabile, dal tipo di dominio al test che lo dimostra. Se per descriverlo serve una «e», sono due slice.

## Ciclo

Chi coordina fa il passo 1, il cancello finale e la pull request. Rosso va a un agente, Verde e Bello insieme a un altro, Attacca a un terzo, la verifica dei finding a un quarto, secondo la regola [Agenti isolati](../../../AGENTS.md#agenti-isolati).

1. **Nomina.** Trova la regola nella specifica e i termini nel [glossario](../sigylowire/references/domain.md). Se la regola manca, chiedi: non inventarla nel codice.
2. **Rosso.** Scrivi un test che descrive il comportamento e, nel modulo `adversary` accanto, uno per chi prova ad abusarne. Aggiungi solo le firme che servono a compilare: un test che non compila non è ancora rosso. Guardali fallire per il motivo previsto.
3. **Verde.** Scrivi il minimo codice che lo fa passare, con le forme della skill [`sigylowire`](../sigylowire/SKILL.md) e nell'anello giusto della [Rosette](../sigylowire/references/rosette.md).
4. **Bello.** Togli duplicazioni, rinomina, accorcia. I test non cambiano in questo passo.
5. **Attacca.** Applica [`sigylowire-adversary`](../sigylowire-adversary/SKILL.md) al diff. Ogni problema confermato torna al passo 2 come test.

Un test già rosso o già in main non si modifica per farlo passare. Se è il test a essere sbagliato, correggilo in un commit separato che cita la regola della specifica.

## Dove stanno i test

| Test | Dove |
|---|---|
| Valori e formato | in fondo al file di `core/`, `mod tests` |
| Casi d'uso | `application/tests.rs`, con i doppi di `application/fakes.rs` |
| Abuso | `mod adversary` dentro il modulo di test che riguarda |
| Vettori fissi del formato | `tests/` del dominio |
| Librerie vere e vettori crittografici | `tests/` dell'adattatore |

Un doppio può anche mentire: un `FrameOpener` disonesto o un archivio guasto dicono più di uno che collabora.

## Quali test

| Tocchi | Servono almeno |
|---|---|
| Lettura o scrittura di byte | round-trip, ogni troncamento, ogni bit-flip, vettore fisso |
| Filtro o finestra | replay, fuori ordine, bordo dell'epoca, filtro pieno |
| Chiavi o ratchet | fuori ordine, crash prima dell'invio, `Debug` oscurato |
| Risposte di rete | stesso esito e stessa dimensione per ogni causa |
| Letture e cancellazioni del client | stesso traffico con posta e senza |
| Bug segnalato | prima il test che lo riproduce |

Il nome del test è la regola in forma di frase: `a_forged_frame_does_not_burn_the_tag_of_the_real_one`, non `test_replay_2`. Tempo e casualità entrano dal test, mai dall'ambiente.

I vettori fissi cambiano solo quando cambia la specifica, mai rigenerandoli dal codice che verificano. Se uno si rompe, correggi il codice. Se il cambio di formato è voluto, passa prima dalla specifica, che decide versione o `suite`; poi aggiorna il vettore.

## Cancello finale

Nel ciclo lancia solo i test del crate toccato (`cargo test -p <crate> <nome>`). Alla fine, una volta, gli stessi controlli della CI:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo run --locked -p architecture-guard
cargo test --workspace --locked
sh tools/check-skills.sh
```

Nella pull request scrivi: regola della specifica, test aggiunti, attacchi provati e il loro esito, limiti rimasti.
