# Invariants

Status: **decided** = agreed with the maintainer. **proposed** = needs the
maintainer's yes. Every invariant names the test that would catch its
breach.

## Access (accepted 26 Nov 2026)

| ID | Invariant | Status | Caught by |
|---|---|---|---|
| R-1 | **Default deny.** What no rule allows is denied. | decided | `policy` table tests, empty rule set |
| R-2 | **Deny wins.** A matching deny beats any matching allow. | decided | `policy` table and property tests |
| R-3 | **A model never widens.** The rules decide first, and without a model. After an `allow` by a rule a model may refuse the call or ask for a person; it can never turn a `deny` into an `allow`, and nothing it writes becomes a rule before a person has signed it. | decided 28 Dec 2026 (before: no model in the decision) | `policy.Decide` signature; `policy` and `gateway` review tests over every verdict |
| R-4 | **The rules are deterministic.** The same call, the same objects, rule set version and time give the same decision by the rules. A model's verdict is not repeatable, so the record holds it beside the decision, with the model's name. | decided 28 Dec 2026 (before: the whole decision) | `policy` property test; `record` golden file |
| R-5 | **Recorded before it runs.** The decision record is in the journal before a call is forwarded. In enforce mode a call without a record is not executed. | decided | `gateway` tests with a failing journal |
| R-5a | **A refusal is answered first, recorded second.** At most 1024 refusals wait for the journal, in order, each written once. Only the end of the process loses them, and none of them was forwarded. | proposed; until now R-5 held for refusals too | `gateway` refusals tests |
| R-6 | **Rules change only by patch.** The rule set changes only through an accepted patch, and the patch record is in the journal before the patch takes effect. | decided | `rules` tests; verifier recomputes the rule set version |
| R-7 | **A guardian never widens.** A patch signed or proposed by a guardian key widens no one's access. | decided | `checker` negative tests |
| R-8 | **A guardian patch expires.** Every guardian patch has an expiry no longer than the configured limit. | decided | `checker` negative tests; `policy` expiry tests |
| R-9 | **Guardian patches name only their evidence.** A guardian patch names only agents that appear in the records it cites. | decided | `checker` negative tests |
| R-10 | **Unknown is critical.** An operation that is not in the catalog, or whose confirmation no longer matches what the server describes, is treated as critical. | decided | `catalog` and `policy` tests |
| R-11 | **The guardian goes through the gateway.** The guardian reads and proposes only through doorward's own tool server, behind the gateway; its calls are recorded like any agent's. | decided | `guardian` integration test reads its calls back from the journal |
| R-12 | **An answer gives no more than a question would.** In enforce mode, where a confirmation describes what an operation's answers hold, an agent gets an answer only if the rules allow it every thing in it; one that cannot be read is withheld. | proposed | `httpgw` hold tests; `catalog` and `message` fuzz targets |

## Evidence (carried from the earlier specification)

| ID | Invariant | Status |
|---|---|---|
| I-1 | **Attributed.** Each call records agent, principal and client, and how they were proven. Unknown stays unknown; nothing is inferred. | plan |
| I-5 | **Observe fails open, visibly.** In observe mode the call is forwarded when the journal is down, and the loss is recorded as a gap once it is back. | plan |
| I-6 | **Decided is not executed.** Decision and outcome are separate records. No outcome record means unknown, never "did not run". | plan |
| I-7 | **Chained.** Each record's hash covers the previous record's hash; `seq` has no holes. A program that shares no code with doorward can verify it. | plan |
| I-8 | **Same bytes.** The body sent upstream is the body received, never a re-encoding. | plan |
| I-9 | **Unreadable messages.** Observe: forward untouched, record as unreadable. Enforce: refuse. | decided |
| I-10 | **Credentials.** Never in a record or a log. In observe mode the agent's `Authorization` header reaches the upstream unchanged. | decided |
| I-10a | **The gateway's credential while observing.** On a server whose configuration says `observe_with_credential`, observe mode replaces the agent's `Authorization` header with the gateway's credential, as enforce mode does, and only for a token that was verified. Changes I-10 for that server alone; off unless configured. | proposed |
| I-11 | **Arguments redacted.** A record holds the arguments' shape and hash, plus the values the catalog names as the operation's objects. | plan |
| I-12 | **Versioned.** Every record has `schema`. A later version only adds. The verifier accepts every earlier version. | plan |
| P-1 | **Exact numbers.** Equal argument hashes mean equal values. Arguments with a number the canonical form cannot hold exactly get no hash, and enforce mode refuses them. | decided |
| P-2 | **Configured upstreams only.** A request cannot choose its destination. | proposed |
| P-3 | **Strings are data.** Strings an agent, an upstream or a model controls are escaped in pages and never interpreted. | proposed |

## Withdrawal (proposed 24 Dec 2026)

Specified in [withdrawal.md](withdrawal.md).

| ID | Invariant | Status | Caught by |
|---|---|---|---|
| W-1 | **Reaches running work.** In enforce mode, when the right behind a running request is withdrawn, doorward stops that request. | proposed | `gateway` and end-to-end withdrawal tests, also in the gap between deciding and forwarding |
| W-2 | **Stops only what lost its right.** Work that is still allowed is never stopped. Expiry alone is not a withdrawal. | proposed | `policy` property test; tests with an expiring token, an expiring grant and unrelated patches |
| W-3 | **Bounded.** The time from accepted withdrawal to stop has a stated limit, and doorward measures it. | proposed | End-to-end tests with the limits; `ms` in the `stop` record |
| W-4 | **Proven.** Every stop is a chained record that names its cause: a patch, a security event or a token check. | proposed | `gateway` tests with a failing journal; `doorward-verify` |
| W-5 | **Honest.** The record says what doorward did (closed the connection, sent a cancel). It never claims that the tool server stopped. | proposed | `record` golden file; cancel tests |
| W-6 | **Signals only narrow.** A signal from the identity provider can stop or refuse. It never grants anything. | proposed | `gateway` tests: no event or answer turns a refusal into a forward |

## Open questions for the maintainer

| Question | Current behaviour |
|---|---|
| I-10 and credential injection: should a server with a configured credential get the gateway's credential in observe mode too? | Only in enforce mode, so I-10 holds as written. Proposed: also in observe mode where a server's configuration asks for it (I-10a) |
| I-11 adds the operation's object in clear. Is that acceptable for every service, or only where the maintainer confirms it per operation? | Only where a human-signed catalog confirmation names the argument |
