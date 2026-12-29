# Security

SigyloWire and SigyloMail are experimental and **have not received an independent audit**. Do not use them to protect real communications.

## Reporting a vulnerability

Use [GitHub private reporting](https://github.com/pietrangelo/SigyloMail/security/advisories/new). Do not open public issues, discussions or pull requests: they would expose the problem before the fix. English reports are welcome.

Write, if you can:

- the commit and the part involved (specification, crate, CI);
- how to reproduce the problem;
- what the attacker gains, for example reading a message or linking sender and recipient.

Do not include other people's data or real keys.

## What is of interest

- Loss of confidentiality or integrity of messages.
- Metadata that allows linking sender, recipient, IP address and time.
- Replay, observable differences between errors, unlimited resource consumption.
- Dependencies or workflows that allow the code to be altered.

The limits already declared in the specification are not vulnerabilities. A way to overcome them more easily than declared is one.

Only the `main` branch is fixed: there are no published versions yet.
