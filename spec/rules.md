# Rules and the decision

Package `internal/domain/policy`.

## Rule

| Field | Meaning |
|---|---|
| `agent` | An agent, or `"*"` for any |
| `server` | A server name |
| `ops` | Operation names, or `["*"]` |
| `objects` | Optional list of objects; the rule then matches only calls whose object is in it |
| `effect` | `allow`, `deny`, or `watch` (records a match, decides nothing) |

A rule's id is the first 12 hex characters of its patch digest, `/`, its
index in the patch.

## The rule set at a time

From the accepted patches, in journal order: every rule of every patch
that is not revoked and whose `expires` is after the time; the latest
mode of each server (default `observe`); the latest confirmation of each
operation.

## Decide

```
Decide(call, ruleSet, catalog, now) → decision
```

Pure (R-3, R-4). In order:

1. Unreadable: `deny`, reason `unreadable`.
2. Tier `protocol`: `allow`, reason `protocol`. Exception (proposed): a
   `GET` stream or `subscriptions/listen` that matches a `deny` rule with
   `ops` `["*"]` and no `objects` is a `deny`, reason `denied_by_rule`,
   that rule. Patches signed before this rule existed get this effect too.
3. Arguments not exact: `deny`, reason `args_not_exact`.
   The object argument not a string, or present only as a case variant of
   its name, which a folding upstream would read: `deny`, reason
   `object_invalid`.
4. A matching `deny` rule: `deny`, reason `denied_by_rule`, that rule (R-2). The first in order is named.
5. A matching `allow` rule: `allow`, reason `allowed`, that rule. For a `critical` or `unconfirmed` call the rule must name the operation; `"*"` does not open it.
6. Otherwise `deny`, reason `not_allowed` (R-1).
7. In enforce mode, an `allow` by a rule for a call whose grade is not `verified` becomes `deny`, reason `identity_not_verified`. Protocol calls keep their `allow`: with an issuer configured an unverified token is refused earlier, with `401`.

Every matching `watch` rule is listed on the decision whatever the effect.

Matching: agent equal or `"*"`; server equal; operation in `ops` or
`ops` is `["*"]`; and, if the rule has `objects`, the call has an object
in it. A deny with objects therefore does not match a call without an
object; to stop those too, deny the operation itself.

## Decide again

```
Withdrawn(call, ruleSet, started, now) → decision, withdrawn
```

For a running request (withdrawal.md). The same steps, with `allow` rules
live at `started` and `deny` rules live at `now`. The call keeps its
original tier and object. Withdrawn when the server is in enforce mode in
`ruleSet` and the decision is `deny`.

## Modes

| Mode | Denied call | Allowed call |
|---|---|---|
| `observe` | Forwarded; the record says `deny` and `enforced: false` | Forwarded |
| `enforce` | Refused (gateway.md) | Forwarded |

A server's mode changes only by a `settings` patch.

## Tests

Table tests for every step; property tests: deterministic, adding a deny
never turns a deny into an allow, adding an allow never turns an allow
into a deny, and an empty rule set denies every non-protocol call; the
passing of time alone never withdraws.
