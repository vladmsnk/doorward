# Roadmap

Doorward restarted on 26 Nov 2026 from an empty tree. The earlier
implementation and its roadmap are in the history up to commit `43cdff3`.

## What doorward is

A self-hosted gateway between AI agents and a company's tool servers.
People grant access with signed rules; the gateway decides every call
before it reaches the server and records it in a hash-chained journal; a
guardian reads the journal and proposes temporary narrowing patches that
a deterministic checker validates and a person signs. The design borrows
from OpenAI and Cisco's Shirudo: the author of a rule is not trusted, a
key and a mechanical check are.

## Decisions

| Question | Decision |
|---|---|
| First service | Jenkins behind an MCP server |
| Order | The guardian is tried in shadow before enforcement is built |
| Guardian rights | Proposes; a person signs. A guardian key may sign only `observe` patches unless the operator lists more classes for it |
| Guardian engine | Built-in deterministic detectors; a model is optional and only explains |
| Default | Deny |
| Rule granularity | Agent, operation, object |
| Storage | PostgreSQL |
| Dependencies | Standard library, plus the PostgreSQL driver |

## Steps

One step, one commit, with negative tests. A milestone is passed when its
demonstration runs from a clean checkout.

### Stage 1: see

| # | Step | State |
|---|---|---|
| 1 | Pass-through proxy | |
| 2 | Hash-chained journal | |
| 3 | Attribution | |
| 4 | Audit pages | |
| 5 | Outcome records | |
| 6 | Independent verifier | |
| 7 | Catalog of operations | |
| 8 | Jenkins profile | |

**Milestone 1, inventory.** Three agents use Jenkins through doorward; the
pages show who calls what, on which jobs, at what tier; the export
verifies independently. Nothing is blocked.

### Stage 2: rules in shadow

| # | Step | State |
|---|---|---|
| 9 | Decision engine, default deny | |
| 10 | Objects in rules | |
| 11 | Patches and the rule log | |
| 12 | Signatures | |
| 13 | Expiry and revocation | |
| 14 | Checker | |
| 15 | Replay | |
| 16 | Baseline draft | |
| 17 | Signing page | |

**Milestone 2, baseline in shadow.** The Jenkins owner signed a baseline;
the journal shows what would be denied; legitimate work is not in that list.

### Stage 3: guardian in shadow

| # | Step | State |
|---|---|---|
| 18 | Guardian reader through the doorward tool server | |
| 19 | Guardian proposals | |
| 20 | Evidence binding | |
| 21 | Self-test in patches | |

**Milestone 3, does the guardian help.** A burst of 200 builds produces a
proposal a person signs without edits.

### Stage 4: enforcement

| # | Step | State |
|---|---|---|
| 22 | Verified identity (JWT, JWKS, RFC 9728) | |
| 23 | Enforce mode per server | |
| 24 | Fail closed | |
| 25 | Credential at the gateway | |

**Milestone 4, MVP.** The seven checks of `scripts/demo.sh` pass: expired
token refused, ungranted server refused, ungranted operation refused,
ungranted object refused, no way around the gateway, a burst stopped by a
signed guardian patch that expires on its own, legitimate work untouched.

## After the MVP, on demand

| Direction | Adds | When |
|---|---|---|
| Prevent more | Rate limits in rules, approval of an exact call, conditions on other arguments | A named case where a permitted operation is harmful by count, amount or target |
| Guardian on its own | Guardian key allowed to sign `narrow`, budgets, protected list | People sign guardian proposals unchanged, and the wait is too long |
| More services | Profiles for other MCP servers, an HTTP API adapter from OpenAPI, several gateways | A named service |
| Finer identity | Token exchange per person, rules by group, sender-constrained tokens | Agents must see only what their person sees |
| Standards | AuthZEN evaluation API, CAEP events, SIEM export, external checkpoints | A security or audit team asks |
