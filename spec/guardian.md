# Guardian

Reads the journal, notices behaviour the rules did not foresee, and
proposes narrowing patches. It decides no call (R-3). Packages
`internal/domain/detect` (pure detectors), `internal/app/guardian`.

## The doorward tool server

doorward serves its own MCP tools as the server named `doorward`, behind
its own gateway, so every guardian call is decided and recorded like any
other (R-11). Any agent can be a guardian through it, including a
general-purpose coding agent.

| Tool | Tier | Does |
|---|---|---|
| `journal_recent` | read | Decision records after a `seq`, at most 500, optionally for one agent or server |
| `rules_active` | read | Accepted patches in force, with expiry |
| `proposals_pending` | read | Proposals waiting for a signature, made within the proposal lifetime |
| `propose_patch` | write | Takes a patch and an optional JWS; returns `accepted`, `pending` or `refused` with check codes |

It is always in enforce mode, whatever the rule set says, since it shows
the whole journal: the guardian agent needs a verified token (so an issuer
must be configured) and a human-signed `widen` patch naming these tools.

## Detectors

Pure functions of the decision records in a window and the rule set.
Records of calls refused for their token, and records with grade
`unknown`, are not counted: their agent is whatever a token claimed. Nor
(proposed) are refusals that say nothing about the call: `rules_stale`,
`provider_unreachable`, `resume_after_stop`, `too_many_unanswered`,
`id_in_use`. An outage would otherwise propose a deny that ends the
running calls of every agent that retries.
Defaults: `burst_count` 30, `burst_window` 5 min, `burst_ratio` 10,
`probe_count` 5, `ttl` 1 h. Protocol calls are not counted.

| Detector | Finding when | Proposed patch |
|---|---|---|
| `burst` | One agent calls one operation on one server more than `burst_count` times within `burst_window`, and more than `burst_ratio` times its average for such a window over the previous day | `narrow`: deny that agent that operation |
| `probing` | One agent that holds an allow rule on a server gets `probe_count` or more `deny` decisions there within the window (before a baseline is signed every call is a deny, so agents without a grant are not counted) | `narrow`: deny that agent every operation on that server |
| `critical` | An agent's call to an operation confirmed `critical` is denied (unconfirmed operations are denied by default and would flood this) | `narrow`: deny that agent that operation |

Each proposal has `expires` = now + `ttl` (default 1 h), `evidence` =
the records behind it (at most 50), and a self-test: the offending call
must be denied; the agent's most frequent other allowed call, if any,
must stay allowed.

No proposal is made when an accepted patch in force already denies it, or
a pending proposal covers it.

## Optional model

When configured, the guardian asks an OpenAI-compatible chat endpoint to
explain a finding in plain words. The prompt holds the finding's counts,
agent, server and operation names, as data. The answer goes only into
`note` and is shown escaped (P-3); it never changes a rule, an expiry or
evidence. Without configuration nothing leaves the machine.

## Tests

Detector tables with fixed records; no proposal for a covered finding;
the integration test runs the guardian against a gateway and finds its own
calls in the journal.
