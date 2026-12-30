# Roadmap

Doorward restarted on 26 Nov 2026 from an empty tree. The 25 steps of the MVP are done.
Milestones 1 to 3 are demonstrated by the end-to-end tests in
`cmd/doorward` (with a burst of 40 builds), milestone 4 by `make demo`. The earlier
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
| First service | A CI server behind an MCP server |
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
| 1 | Pass-through proxy | done |
| 2 | Hash-chained journal | done |
| 3 | Attribution | done |
| 4 | Audit pages | done |
| 5 | Outcome records | done |
| 6 | Independent verifier | done |
| 7 | Catalog of operations | done |
| 8 | CI profile | done |

**Milestone 1, inventory.** Three agents use the CI server through doorward; the
pages show who calls what, on which jobs, at what tier; the export
verifies independently. Nothing is blocked.

### Stage 2: rules in shadow

| # | Step | State |
|---|---|---|
| 9 | Decision engine, default deny | done |
| 10 | Objects in rules | done |
| 11 | Patches and the rule log | done |
| 12 | Signatures | done |
| 13 | Expiry and revocation | done |
| 14 | Checker | done |
| 15 | Replay | done |
| 16 | Baseline draft | done |
| 17 | Signing page | done |

**Milestone 2, baseline in shadow.** The CI server's owner signed a baseline;
the journal shows what would be denied; legitimate work is not in that list.

### Stage 3: guardian in shadow

| # | Step | State |
|---|---|---|
| 18 | Guardian reader through the doorward tool server | done |
| 19 | Guardian proposals | done |
| 20 | Evidence binding | done |
| 21 | Self-test in patches | done |

**Milestone 3, does the guardian help.** A burst of builds produces a
proposal a person signs without edits.

### Stage 4: enforcement

| # | Step | State |
|---|---|---|
| 22 | Verified identity (JWT, JWKS, RFC 9728) | done |
| 23 | Enforce mode per server | done |
| 24 | Fail closed | done |
| 25 | Credential at the gateway | done |

**Milestone 4, MVP.** The seven checks of `scripts/demo.sh` pass: expired
token refused, ungranted server refused, ungranted operation refused,
ungranted object refused, no way around the gateway, a burst stopped by a
signed guardian patch that expires on its own, legitimate work untouched.

### Stage 5: integration

A company that has Keycloak, MCP servers and agents puts doorward in front
of them without writing JSON by hand or reading the source.

| # | Step | State |
|---|---|---|
| 26 | `doorward check`; the log says why a token is refused | done |
| 27 | Drafts for a server without a profile; what enforce mode would refuse | done |
| 28 | `doorward init`: a configuration from the agents' MCP client file | done |
| 29 | Observe with doorward's credential (changes I-10) | done, waits for the maintainer |
| 30 | Scopes that get MCP clients the right token | done |
| 30a | Audiences and agent claims as Entra ID and Okta issue them (changes spec/identity.md) | done |
| 31 | Container image, Helm chart, secrets from files | done; no image published yet |
| 31a | Docker Compose for one machine, sign-in of an agent outside Kubernetes | done |
| 32 | Objects from several arguments, operations told apart by an argument (changes the trusted core) | needs a spec |

Step 32 comes from real servers: Gitea's tools take `owner` and `repo`,
and `branch_write` creates or deletes by its `method`; the Kubernetes
server needs kind and namespace. Today a grant there covers the whole tool.

**Milestone 5, seamless.** From an existing Keycloak, a tool server and an
agent to an enforcing server, with documented commands only.

## After the MVP, on demand

| Direction | Adds | When |
|---|---|---|
| Prevent more | Rate limits in rules, approval of an exact call, conditions on other arguments | A named case where a permitted operation is harmful by count, amount or target |
| Guardian on its own | Guardian key allowed to sign `narrow`, budgets, protected list | People sign guardian proposals unchanged, and the wait is too long |
| More services | Profiles for other MCP servers, an HTTP API adapter from OpenAPI, several gateways | A named service |
| Finer identity | Token exchange per person, rules by group, sender-constrained tokens | Agents must see only what their person sees |
| Standards | AuthZEN evaluation API, CAEP events, SIEM export, external checkpoints | A security or audit team asks |
