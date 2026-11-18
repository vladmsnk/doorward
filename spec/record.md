# Record schema v1

One JSON object per journal line.

Beyond the roadmap's field list, and agreed: `kind`, `hash`, `request.*`.

## Every record

| Member | Type | Meaning |
|---|---|---|
| `schema_version` | string | `"1.0"` |
| `kind` | string | `call.decision`, `call.outcome` or `gap` |
| `seq` | integer | Position in the journal: 0, 1, 2, … without holes |
| `prev_hash` | string | `hash` of the record before. For `seq` 0: `sha256:` + 64 zeros |
| `ts` | string | Doorward's clock, UTC: `2026-11-10T09:15:02.118Z` (always three decimals) |
| `hash` | string | This record's hash |

Values doorward writes:

- Strings, integers up to ±(2^53 − 1), booleans, objects, arrays.
- No fractional numbers. No `null`: unknown means the member is absent.
- Member names: lower-case ASCII and underscores.
- Digests: `sha256:` + 64 lower-case hex digits.

## Hashing

```
hash = "sha256:" + hex(SHA-256(canonical form of the record without "hash"))
```

Canonical form is RFC 8785, in UTF-8. `prev_hash` is inside the hashed
content, so each hash covers every record before it.

**Exact numbers (P-1).** RFC 8785 writes a number as its double.
Arguments are hashed only if every number survives that unchanged:

| In the request | Canonical | Hashed? |
|---|---|---|
| `1200`, `1200.0`, `1.2e3` | `1200` | yes |
| `0.1` | `0.1` | yes |
| `12500.000000000000001` | `12500` | no |
| `12345678901234567891` | `12345678901234567000` | no |
| `1e400` | not a double | no |

## `call.decision`

Written for every attempt, before the call is forwarded.

| Member | Type | Present | Meaning |
|---|---|---|---|
| `mode` | string | always | `observe` or `enforce` |
| `attempt_id` | string | always | Unique per attempt. Up to 64 of `a-z 0-9 _` |
| `logical_op_id` | string | if arguments were hashed | Digest of canonical `{"server", "tool", "arguments"}`. Missing arguments count as `{}`. Same for every retry |
| `actor.agent` | string | if known | The software making the call |
| `actor.principal` | string | if known | The identity the credential names |
| `actor.on_behalf_of` | string | if known | The person the agent acts for |
| `actor.device` | string | if known | The machine the call came from |
| `actor.grade` | string | always | `asserted`, `idp-verified`, `idp-verified+mfa`, `device-bound`, `device-bound-hw` |
| `target.server` | string | always | The upstream's configured name |
| `target.tool` | string | for a readable `tools/call` | Tool name as sent |
| `target.operation_tier` | string | with `tool` | `read`, `write`, `critical`, `unreviewed` |
| `request.parse` | string | always | `ok`, `args_not_canonical` (readable, arguments not hashed), `unparsed` (unreadable) |
| `request.reason` | string | if `parse` is not `ok` | `invalid_json`, `invalid_utf8`, `duplicate_key`, `not_jsonrpc`, `batch`, `too_large`, `number_not_exact` |
| `request.method` | string | unless `unparsed` | JSON-RPC method |
| `request.body_sha256` | string | unless the body was over the size limit | Digest of the body exactly as received and forwarded |
| `args.redacted_view` | JSON value | for a readable `tools/call` | Shape of the arguments, no values: member names stay, each value becomes the name of its type |
| `args.sha256_of_canonical` | string | if arguments were hashed | Digest of the canonical arguments |
| `rule_set_version` | string | if a rule set is loaded | Version the decision was made under |
| `would_decision.effect` | string | always | `allow`, `deny`, `approval_required`, `error` (rules failed on this call), `not_evaluated` (no rule set) |
| `would_decision.rule_id` | string | if a rule decided | The deciding rule |
| `would_decision.reason_code` | string | for `deny`, `approval_required`, `error` | Stable code |
| `enforced_decision.effect` | string | always | `allow`, `deny`, `approval_required`. Always `allow` in observe mode |
| `enforced_decision.rule_id` | string | if a rule decided | The deciding rule |
| `enforced_decision.reason_code` | string | unless `allow` | Stable code |
| `correlation.traceparent` | string | if sent and well-formed | W3C trace context header |

## `call.outcome`

Written after an attempt whose enforced effect was `allow`. At most one per
attempt. A refused or held attempt has none.

| Member | Type | Present | Meaning |
|---|---|---|---|
| `attempt_id` | string | always | The attempt this belongs to |
| `forwarded` | boolean | always | The request was handed to the upstream connection |
| `outcome.status` | string | always | `ok`, `tool_error` (the tool reported an error), `rpc_error`, `http_error`, `not_sent` (upstream unreachable), `unknown` (no complete answer seen) |
| `outcome.upstream_error` | string | on an error | JSON-RPC error code or HTTP status. Never the upstream's message or result content |
| `outcome.latency_ms` | integer | if an answer was seen | From forwarding to the end of the answer |

An `allow` decision without an outcome record means: outcome unknown.

## `gap`

Written when the journal is back after calls were forwarded unrecorded.

| Member | Type | Present | Meaning |
|---|---|---|---|
| `from_ts`, `to_ts` | string | always | When records could not be written |
| `unrecorded` | integer | if known | Calls forwarded without a decision record |
| `reason` | string | always | Stable code |

## Versions

- `schema_version` is `major.minor`.
- A minor version may add a kind, a member or an enumerated value. It never removes, renames, changes a meaning or changes hashing.
- Anything else is a new major version.
- Checking the chain needs no knowledge of kinds or members.
- The verifier keeps golden journals for every version and passes all of them.

## Export

- JSON Lines: one record per line, UTF-8, `\n` after each, in `seq` order.
- Member order and spacing in a line do not matter.
- A complete export starts at `seq` 0. A segment starts later; the verifier says that its first `prev_hash` was taken on trust.

## What a verifier checks

Chain, stopping at the first failure with its line number and `seq`:

1. The line is one JSON object without duplicate member names.
2. `hash` matches the computed hash.
3. `seq` is the previous `seq` + 1, and `prev_hash` is the previous `hash`.
4. A complete export starts at `seq` 0 with the zero `prev_hash`.

Content, reported separately:

5. Every `call.outcome` follows a `call.decision` with the same `attempt_id` and an enforced `allow`. No attempt has two outcomes.
6. `ts` going backwards is a warning.

A flipped byte, a deleted line and two swapped lines each fail check 2 or 3.

## Example

The two records below are in [examples/journal-v1.jsonl](examples/journal-v1.jsonl).

| Hash | Taken over |
|---|---|
| `request.body_sha256` | `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"create_payment_draft","arguments":{"invoice_id":"inv_7Q2M9X4K","amount":1200,"currency":"EUR"}}}` |
| `args.sha256_of_canonical` | `{"amount":1200,"currency":"EUR","invoice_id":"inv_7Q2M9X4K"}` |
| `logical_op_id` | `{"arguments":{"amount":1200,"currency":"EUR","invoice_id":"inv_7Q2M9X4K"},"server":"invoices","tool":"create_payment_draft"}` |

```json
{
  "schema_version": "1.0",
  "kind": "call.decision",
  "seq": 0,
  "prev_hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "ts": "2026-11-10T09:15:02.118Z",
  "mode": "observe",
  "attempt_id": "att_01jcb2m6q8zk4t9v3w5x7y8z9a",
  "logical_op_id": "sha256:d9a60267aa9b8c5f1cf90542c6b50e9ff7905133e1ba092862d50efb7c353e3b",
  "actor": {
    "agent": "invoice-assistant",
    "principal": "svc-invoice-assistant",
    "on_behalf_of": "alice@example.test",
    "grade": "asserted"
  },
  "target": {
    "server": "invoices",
    "tool": "create_payment_draft",
    "operation_tier": "unreviewed"
  },
  "request": {
    "method": "tools/call",
    "parse": "ok",
    "body_sha256": "sha256:b49bad34e478ee722d640414df5b5a5c588dfe5750b092c8a37bb480d3dd4179"
  },
  "args": {
    "redacted_view": {"amount": "number", "currency": "string", "invoice_id": "string"},
    "sha256_of_canonical": "sha256:723353b553d1a8d86c2645fbdd52c347d7a45fd3d4d5cdd68f78857e680ccfa3"
  },
  "would_decision": {"effect": "not_evaluated"},
  "enforced_decision": {"effect": "allow"},
  "correlation": {"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
  "hash": "sha256:3c5d145b2f54457e53cf4ad94e462e03c5e406221f5ad7ef9452037169471f30"
}
```

```json
{
  "schema_version": "1.0",
  "kind": "call.outcome",
  "seq": 1,
  "prev_hash": "sha256:3c5d145b2f54457e53cf4ad94e462e03c5e406221f5ad7ef9452037169471f30",
  "ts": "2026-11-10T09:15:02.164Z",
  "attempt_id": "att_01jcb2m6q8zk4t9v3w5x7y8z9a",
  "forwarded": true,
  "outcome": {"status": "ok", "latency_ms": 41},
  "hash": "sha256:a8099b336de1f26440f80d8cbfc96bbb50f47c8fea98a52ad09fb657e5b22afa"
}
```

## In code

Package `internal/domain/record`. Pure: no I/O, no clock.

| Function | Does |
|---|---|
| `Seal(record, previous)` | Sets `schema_version`, `kind`, `seq`, `prev_hash` and `hash`, whatever the caller put there. Returns the line in canonical form. `ts` is the caller's |
| `Check(line, previous)` | Passes if the hash matches the content and `seq` and `prev_hash` continue the chain. Fails with `ErrMalformed`, `ErrHashMismatch` or `ErrBrokenLink` |
| `ArgumentsDigest(arguments)` | `args.sha256_of_canonical` |
| `LogicalOpID(server, tool, arguments)` | `logical_op_id` |

Not implemented yet: `Seal` does not check a record's members against this
schema (required members, enumerations, valid UTF-8).

## Not defined yet

| What | Step |
|---|---|
| The member for full capture of arguments | when a partner asks |
| The list of `reason_code` values | A14 |
| Final members of `gap` | A10 |

## Open questions

| # | Question | Proposed |
|---|---|---|
| 1 | One `grade` for the actor, or one per member? The roadmap says both. | Applied in A7: one. Per-member in a minor version when Mode C needs it |
| 2 | Record only `tools/call`, or every request (`tools/list`, `resources/read`, `initialize`)? | Applied in A5: every request, every notification and every unreadable body. A client's response gets none |
| 3 | Are the glossary's "principal" and "on-behalf-of" what the roadmap means? They decide what B6 flags. | Applied in A7: the principal is the party acting (`act.sub`, else `sub`); on-behalf-of is `sub` when there is an `act`. The maintainer has not confirmed this reading |
| 4 | Keep `request.body_sha256`? It makes "bytes evaluated = bytes forwarded" checkable, and it is a hash of data that can be personal. | Keep. |
| 5 | Maximum length of an agent-controlled string (tool name, client name), and what happens beyond it? | Applied in A5 for method and tool names: 256 bytes; longer makes the message `unparsed` |
