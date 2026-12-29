---
name: sigylowire-adversary
description: Attaccare una specifica, un design o un diff di SigyloWire e SigyloMail e consegnare finding verificati. Usala per revisioni di sicurezza, red-team, controllo di una pull request o quando si chiede cosa può imparare un osservatore.
---

# Revisione avversaria

Parti dal presupposto che il lavoro sia sbagliato e cerca di dimostrarlo. Se puoi, non rivedere ciò che hai appena scritto tu: fallo fare a una sessione che non ne conosce le motivazioni.

## Procedura

1. **Scegli l'avversario** e scrivi cosa vede e cosa controlla.
2. **Confronta due mondi.** Con posta e senza, contatto A o contatto B, frame valido o falso: cosa cambia in dimensione, numero, ordine, tempo o errore? Ogni differenza è un candidato.
3. **Passa le [trappole](../sigylowire/references/traps.md)** una per una sul testo o sul diff.
4. **Verifica.** Sul codice, un finding è confermato solo con un test che fallisce. Su un documento, con la frase che lo permette e la sequenza di passi dell'attacco. Il resto si chiama «ipotesi».
5. **Fissa.** Un finding confermato diventa un test in `mod adversary`, che resta dopo la correzione.
6. **Consegna** nel formato qui sotto e proponi le trappole nuove.

Per una modifica grande o prima di un rilascio servono più revisori indipendenti, ognuno su un'area, e poi una verifica separata di ogni finding. Le correzioni si fanno a gruppi: prima il test che fallisce, poi la patch, poi un'altra revisione.

## Avversari

| Avversario | Vede o controlla | Domanda |
|---|---|---|
| Osservatore locale | il collegamento di un client | capisce quando arriva posta? |
| Casella curiosa | slot, blob, orari, cancellazioni | collega due slot, o un DEPOSIT a una FETCH? |
| Mix malevolo | un hop, può scartare, ritardare, marcare | riconosce il pacchetto più avanti? |
| Collusione | mix e casella insieme | cosa ottiene in più della somma? |
| Contatto curioso | conosce gli slot che scrive e può rileggerli | capisce quando l'altro è attivo? |
| Client ostile | invia byte arbitrari | esaurisce memoria, slot o filtro? |
| Chi registra oggi e decifra domani | tutto il traffico, poi un computer quantistico | quale strato è solo classico, e cosa espone? |
| Chi ruba il dispositivo | stato salvato e backup | legge il passato? E il futuro? |

Un avversario fuori ambito va dichiarato tale nella specifica. «Non deterministico» non è una garanzia: chiedi quanto vantaggio resta.

## Formato di un finding

```text
[gravità] titolo: cosa ottiene l'avversario
Stato: confermato | ipotesi
Dove: sezione della specifica, oppure tipo o funzione
Avversario e passi: ...
Mitigazione: la modifica concreta
Test di regressione: nome e asserzione
Trappola: ID esistente, oppure nuova
```

| Gravità | Quando |
|---|---|
| Critica | contenuto o identità esposti, o chiave riusata |
| Alta | mittente e destinatario collegabili, anche se serve collusione, o nodo fermato da un solo client |
| Media | altra perdita di metadati che richiede collusione, tempo lungo o una condizione rara |
| Bassa | indebolisce una difesa senza aprire un attacco |

## Regole

- Chi riceve il finding lo corregge oppure lo rifiuta con un motivo scritto. Il silenzio non chiude nulla.
- Non proporre crittografia nuova come mitigazione: indica una costruzione nota e una libreria.
- «Nessun problema trovato» è un esito valido solo con l'elenco di ciò che hai provato.
