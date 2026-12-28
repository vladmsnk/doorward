# Patches

The only way the rule set changes (R-6). Packages
`internal/domain/patch` (format, signature, checks) and
`internal/app/rules` (accepting).

## Format

A JSON object, signed in its canonical form:

| Field | Classes | Meaning |
|---|---|---|
| `type` | all | `"doorward.patch.v1"` |
| `class` | all | `widen`, `narrow`, `observe`, `revoke`, `settings`, `approve` |
| `issued` | all | RFC 3339 |
| `expires` | optional; required for a guardian | RFC 3339 |
| `rules` | `widen` (all `allow`), `narrow` (all `deny`), `observe` (all `watch`) | Rules (rules.md) |
| `revoke` | `revoke` | Digest of the accepted patch to revoke |
| `modes` | `settings` | `{server, mode}` |
| `catalog` | `settings` | Confirmations (catalog.md) |
| `approve` | `approve` | Calls a person says yes to: `{agent, person, server, tool, args}`, `args` the SHA-256 of the exact arguments; `expires` required |
| `evidence` | optional; required for a guardian | `seq` numbers of `decision` records |
| `self_test` | optional; required for a guardian | `{deny: [call], allow: [call]}`, call = `{agent, server, op, object}` |
| `note` | optional | Free text, shown escaped |

A member not in this table, or one that does not belong to the class, is
refused.

## Signature

Compact JWS (RFC 7515) with `alg` `EdDSA` (RFC 8037, Ed25519), `kid` and
`typ` `"doorward-patch+json"`. The payload is the canonical patch; a
payload that is not canonical is refused. The digest is the SHA-256 of
the payload.

## Keys

Configured. The configuration is the only source of trust. A `trust`
record documents what an instance was configured with and grants
nothing.

A patch record read back from the journal counts only if, against the
configured keys:

| Check | Code |
|---|---|
| It verifies with a configured key | `unknown_key`, `bad_signature` |
| The key may sign its class | `class_not_allowed`, `guardian_widens` |
| Its seq is not after the key's `retired_after` | `key_retired` |
| Guardian key: `expires` at most `max_ttl` plus 1 min after the record's `ts` (R-8) | `expiry_required`, `ttl_too_long` |
| Guardian key: evidence cites earlier decisions that are not `unauthenticated` or `token_revoked` nor grade `unknown`, and names every agent of its rules, none `"*"` (R-9) | `evidence_*`, `agent_not_in_evidence`, `wildcard_agent` |

Otherwise the rule set does not load. Whoever can write to the database
still needs a configured key, within its limits.

Retiring a key: set `retired_after` to the last seq whose patches it
signed. They still verify; the key signs nothing new (`key_retired`).
To change a key's classes, retire it and add a new key: classes apply to
every patch a key ever signed.

| Role | May sign | Fixed limits |
|---|---|---|
| `human` | the classes listed for the key | none |
| `guardian` | the classes listed, never `widen`, `revoke`, `settings` or `approve` (R-7) | expiry, evidence, self-test required |

A proposal is a patch without a signature. It is checked as if a guardian
had signed it, and accepted only once a key allowed to sign its class
signs it.

## Checks

The checker is pure. A patch is refused with every code that applies:

| Code | When |
|---|---|
| `malformed` | Not the format above, or members of another class |
| `empty` | No rules, no revoke target, no settings |
| `not_canonical`, `bad_signature`, `unknown_key` | Signature checks |
| `class_not_allowed` | The key may not sign this class |
| `guardian_widens` | A guardian key or a proposal with `widen`, `revoke` or `settings` (R-7) |
| `expiry_required`, `ttl_too_long` | Guardian without `expires`, or longer than the key's `max_ttl_s` (R-8) |
| `key_retired` | The key has `retired_after` set |
| `expired` | `expires` is not after now |
| `evidence_required`, `evidence_unknown` | Guardian without evidence, or a `seq` that is not a decision record |
| `evidence_too_long` | Guardian with more than 1,000 `evidence` entries: each is read. A patch in the journal is not held to it |
| `evidence_unverified` | Evidence refused for its token (`unauthenticated`, `token_revoked`) or with grade `unknown`; with an issuer configured, any evidence whose grade is not `verified` (T-7) |
| `agent_not_in_evidence`, `wildcard_agent` | A guardian rule names an agent absent from its evidence, or `"*"` (R-9) |
| `self_test_required`, `self_test_failed` | Guardian without a self-test, or a self-test call decided otherwise once the patch applies |
| `revoke_unknown`, `revoke_twice` | Revoke target is not an accepted `widen`, `narrow` or `observe` patch, or is already revoked. Settings change by a later `settings` patch |
| `already_accepted` | The same patch was accepted before |
| `unknown_server` | A rule or setting names a server not configured |

## Rule set version

```
v0 = SHA-256("doorward rules v1")
v(n) = SHA-256(v(n-1) || digest(n))
```

over the raw 32-byte values, in journal order. The verifier recomputes it
from the `patch` records.

## Accepting

1. Check; refuse with codes.
2. Append a `patch` record with `rules_before` and `rules_after`, under
   the journal lock and only if no `patch` or `trust` record was appended
   since the rule set was last read; otherwise read it again and retry.
3. Only then does the gateway use the new rule set, and check the running
   requests against it (withdrawal.md).

## Replay

`Replay(candidate, records)` decides each recorded decision again under
the candidate rule set at the record's time and lists those whose effect
changes, with agent, server, operation and object. It changes nothing.
A call's object is known only when it was recorded, that is after its
object argument was confirmed.

## Drafts

A draft is a payload for a person to review and sign; it changes nothing.
`doorward patch withdraw --agent NAME` drafts one `narrow` patch without
expiry: on every configured server, doorward's own included, a `deny` of
`["*"]` without objects, which also ends streams (withdrawal.md). It says
beside the draft: when no call by that name is recorded, which servers
only observe, and which servers it covers.

`doorward grant draft` drafts a `widen` patch for one agent and server. It
says beside the draft when an operation is unknown, critical or
unconfirmed, and when an object was given for one without a confirmed
object argument.

`doorward enforce draft` drafts the `settings` patch that has a server
enforce. Beside it, it decides the recorded calls again under the present
rule set, as if the server enforced now, and lists those it would refuse
by agent, operation, object and reason. `object_unknown` marks a call
recorded before its object argument was confirmed.

An `approve` patch opens nothing the rules forbid: it only keeps the
model from being asked about that call again (checker.md).
`doorward approve draft --seq N` drafts one from the record of a call the
model held back, for 10 minutes unless told otherwise.

## Tests

One negative test per check code; a round trip sign/verify; a byte changed
after signing; the rule set version against a fixed vector.
