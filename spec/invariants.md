# Invariants

Every agent call through doorward is attributed, decided by versioned
rules, and journaled before its outcome returns.

Status: **plan** = from the roadmap. **decided** = agreed with the
maintainer. **proposed** = needs the maintainer's yes.

| ID | Invariant | Status |
|---|---|---|
| I-1 | **Attributed.** Each call records agent, principal, on-behalf-of and device, and how they were proven. Unknown stays unknown; nothing is inferred. | plan |
| I-2 | **Deterministic.** Same request and same rule set version give the same decision. The version is on the record. Model output is never an input. | plan |
| I-3 | **Recorded first.** The decision record is committed before the call is forwarded. Records may share a transaction. | plan, decided |
| I-4 | **Enforce fails closed.** If the decision record cannot be committed, the call is not forwarded. | plan |
| I-5 | **Observe fails open, visibly.** The call is forwarded, and the loss is recorded as a gap once the journal is back. | plan |
| I-6 | **Decided is not executed.** Decision and outcome are separate records. No outcome record means "unknown", never "did not run". | plan |
| I-7 | **Chained.** Each record's hash covers the previous record's hash; `seq` has no holes. A program that shares no code with doorward can verify it offline. | plan |
| I-8 | **Same bytes.** The body sent upstream is the body received, never a re-encoding. | plan |
| I-9 | **Unreadable messages.** Observe: forward untouched, record as unread. Enforce: refuse. | decided |
| I-10 | **Credentials.** Never in a record or a log. In observe mode the agent's `Authorization` header reaches the upstream unchanged. | decided |
| I-11 | **Arguments redacted.** A record holds the arguments' shape and a hash. Full values only for a tool where that is switched on. | plan |
| I-12 | **Versioned.** Every record has `schema_version`. A minor version only adds. The verifier accepts every earlier version. | plan |
| P-1 | **Exact numbers.** Equal argument hashes mean equal values. Arguments with a number the canonical form cannot hold exactly get no hash, and enforce mode refuses them. | decided |
| P-2 | **Configured upstreams only.** A request cannot choose its destination. | proposed |
| P-3 | **Strings are data.** Strings an agent or upstream controls are escaped in reports and never interpreted. | proposed; applied in the inventory report |

## Why P-1 to P-3

- **P-1.** The canonical form stores numbers as doubles, so
  `12345678901234567890` and `12345678901234567891` would share a hash. An
  approval for one would cover the other.
- **P-2.** Without it doorward is an open relay into the firm's network.
- **P-3.** Reports show tool names and client names as HTML.
