# Glossary

One meaning per word, in the specs, the code, the records and the reports.

## Who acts

| Term | Meaning |
|---|---|
| Agent | The software that makes a call: an AI agent or the client application it runs in. |
| Principal | The identity the presented credential names: the subject the upstream would hold to account for the call. It may be a person or a service account. |
| On-behalf-of | The natural person for whom the agent acts, when the credential or the context says who that is. Absent when nobody is named. |
| Device | The machine the call came from, when it is known. |
| Actor | The four above, taken together, with their identity grade. |
| Identity grade | How the actor was proven. In rising order: `asserted` (unverified claims, headers or client information), `idp-verified` (a token whose signature, issuer and audience were checked against the firm's identity provider), `idp-verified+mfa` (the same, with multi-factor authentication in the token), `device-bound` (proof of possession of an enrolled sidecar key), `device-bound-hw` (that key is hardware-held and cannot be exported). |

## What is called

| Term | Meaning |
|---|---|
| Upstream, server | One MCP server behind doorward, named in doorward's configuration. |
| Tool | One operation an upstream offers, named as the upstream names it. |
| Operation tier | How much a tool can change: `read`, `write` or `critical`. `unreviewed` until a person has confirmed a tier. A server's own annotations are suggestions, never trusted for enforcement. |
| Call | One request from an agent to a tool. |
| Attempt | One arrival of a call at doorward. A retry is a new attempt. Named by `attempt_id`. |
| Logical operation | What a call asks for, whoever asks and however often: the upstream, the tool and the arguments. Named by `logical_op_id`, a hash. Retries of one call share it. |

## What is decided

| Term | Meaning |
|---|---|
| Rule | One line of the closed vocabulary: which actors, which tools, which effect, whether it is enforced. |
| Rule set | All rules in force together. |
| Rule set version | The identifier of one exact rule set, stamped on every decision made under it. |
| Shadow, enforce | A rule's enforcement. A shadow rule is evaluated and recorded and stops nothing. An enforced rule can refuse a call. |
| Would-decision | What the rule set says about a call, whether or not anything is enforced. |
| Enforced decision | What doorward actually did with the call: `allow`, `deny` or `approval_required`. |
| Observe mode | The deployment enforces nothing: every call is forwarded. Mode A of the roadmap. |
| Enforce mode | The deployment has at least one enforced rule. A call that cannot be recorded is not forwarded. Modes B and C. |

## What is recorded

| Term | Meaning |
|---|---|
| Record | One line of the journal. Its kinds are in [record.md](record.md). |
| Decision record | The record of an attempt and what was decided, written before the call is forwarded. |
| Outcome record | The record of what happened to a forwarded attempt, written after. |
| Forwarded | Doorward handed the request to the upstream connection. It says nothing about whether the upstream acted. |
| Journal | The ordered, hash-chained sequence of all records. The evidence. |
| Chain | The link between records: each record's hash covers the hash of the one before. |
| Gap | A record saying that calls were forwarded while the journal could not be written, and how many. |
| Checkpoint | A signed statement of the journal's head (`seq`, hash, time) kept outside the database. From A18. |
| Verifier | The separate program that checks a journal export offline. It shares no code with doorward. |
| Canonical form | The one byte sequence a JSON value has under [record.md](record.md#canonical-form). Hashes are taken over it. |
| Redacted view | The shape of a call's arguments without their values. |

## How the work is organized

| Term | Meaning |
|---|---|
| Trusted core | The packages where one wrong line breaks an invariant. Listed in roadmap §4.7. |
| Mode A, B, C | The three ways to deploy: observe-only proxy, enforcing gateway, endpoint sidecar. |
