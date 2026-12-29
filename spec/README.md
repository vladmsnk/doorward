# Specifications

The trusted core is specified here before it is coded. If code and spec
disagree, the spec wins until it is changed.

| File | Holds |
|---|---|
| [invariants.md](invariants.md) | The promises, numbered |
| [glossary.md](glossary.md) | One meaning per term |
| [threat-model.md](threat-model.md) | Assets, adversaries, threats, what remains |
| [fail-modes.md](fail-modes.md) | What happens on each failure, per mode |
| [canonical.md](canonical.md) | The canonical encoder: output, refused input, exact numbers |
| [record.md](record.md) | Journal records: kinds, fields, hash, chain |
| [message.md](message.md) | What is read from an MCP request, and what counts as unreadable |
| [identity.md](identity.md) | Who a call came from: token claims, verification, grades |
| [catalog.md](catalog.md) | Operations, tiers, confirmations, service profiles |
| [rules.md](rules.md) | Rules, the decision, modes |
| [patch.md](patch.md) | Patches: format, classes, signature, checks, rule set version |
| [checker.md](checker.md) | A model looks at calls the rules allow, and can only hold them back |
| [answers.md](answers.md) | What an answer may hold: only what the agent could have asked for |
| [adapt.md](adapt.md) | A model drafts tiers, readings and rules for a new server; a person signs |
| [guardian.md](guardian.md) | The guardian: detectors, proposals, the doorward tool server |
| [gateway.md](gateway.md) | The gateway: forwarding, refusals, credentials |
| [withdrawal.md](withdrawal.md) | What happens to running requests when access is withdrawn (proposed) |
| [verifier.md](verifier.md) | The independent verifier |
| [audit-ui.md](audit-ui.md) | The pages a person reads and signs on |

## Rules

- Invariants are the maintainer's to write and change. One change per commit.
- IDs are never renumbered or reused.
- A commit names the IDs it touches.
- An open question is decided before code depends on it.

## Status

Rewritten on 26 Nov 2026 for the plan in [docs/ROADMAP.md](../docs/ROADMAP.md).
The R invariants were accepted by the maintainer that day. Items marked
**proposed** wait for the maintainer. On 24 Dec 2026 the withdrawal
specification and W-1 to W-6 were added, all proposed. On 28 Dec 2026
the maintainer changed R-3 and R-4: a model may hold back a call the rules
allow; on 29 Dec 2026 they accepted R-5a and R-12. No outside review yet.
