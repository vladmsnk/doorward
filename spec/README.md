# Specifications

The trusted core is specified here before it is coded. If code and spec
disagree, the spec wins until it is changed.

| File | Holds |
|---|---|
| [invariants.md](invariants.md) | The promises, numbered |
| [glossary.md](glossary.md) | One meaning per term |
| [fail-modes.md](fail-modes.md) | What happens on failure, per mode |
| [threat-model.md](threat-model.md) | Assets, adversaries, threats, what remains |
| [record.md](record.md) | Record schema v1 |
| [canonical.md](canonical.md) | The canonical encoder: output, refused input, exact numbers |
| [journal.md](journal.md) | The journal in PostgreSQL: append, one writer, what the database refuses, the check at start |
| [redaction.md](redaction.md) | What a record keeps of a call's arguments |
| [message.md](message.md) | What is read from a request body, and which bodies get a record |
| [proxy.md](proxy.md) | The pass-through proxy: what is forwarded unchanged, `doorward serve` |
| [attribution.md](attribution.md) | Who a call came from, as far as the request says |
| [audit-ui.md](audit-ui.md) | The pages a person reads the journal in, and who may read them |

## Rules

- Invariants are the maintainer's to write and change. One pull request per change.
- IDs are never renumbered or reused.
- A pull request names the IDs it touches.
- An open question is decided before code depends on it.

## Status

Draft. Items marked **proposed** wait for the maintainer. The review by an
outside identity-and-access person has not happened yet.
