# Sicurezza

SigyloWire e SigyloMail sono sperimentali e **non hanno ricevuto un audit indipendente**. Non usarli per proteggere comunicazioni reali.

## Segnalare una vulnerabilità

Usa la [segnalazione privata di GitHub](https://github.com/pietrangelo/SigyloMail/security/advisories/new). Non aprire issue, discussioni o pull request pubbliche: esporrebbero il problema prima della correzione.

Scrivi, se puoi:

- il commit e la parte coinvolta (specifica, crate, CI);
- come riprodurre il problema;
- che cosa ottiene chi attacca, per esempio leggere un messaggio o collegare mittente e destinatario.

Non includere dati di altre persone né chiavi reali.

## Che cosa interessa

- Perdita di riservatezza o integrità dei messaggi.
- Metadati che permettono di collegare mittente, destinatario, indirizzo IP e orario.
- Replay, differenze osservabili tra errori, consumo di risorse senza limite.
- Dipendenze o workflow che permettono di alterare il codice.

I limiti già dichiarati nella specifica non sono vulnerabilità. Un modo per superarli più facilmente di quanto dichiarato lo è.

Si corregge solo il branch `main`: non esistono ancora versioni pubblicate.

## English

Experimental and unaudited: do not rely on it for real communications. Please report vulnerabilities through [GitHub private reporting](https://github.com/pietrangelo/SigyloMail/security/advisories/new), never in public issues. English reports are welcome.
