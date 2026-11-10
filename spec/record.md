# Record schema v1

The shape of every line of the journal, how the lines are chained, and
what a verifier checks. Field names follow roadmap §4.2. Fields this
document adds to that list are marked **(added)** and wait for the
maintainer with the rest of the proposals.

Implements I-1, I-6, I-7, I-11 and I-12, and proposes P-1.

## A record

A record is one JSON object. Every record, whatever its kind, has:

| Member | Type | Meaning |
|---|---|---|
| `schema_version` | string | `"1.0"`. Major and minor. |
| `kind` **(added)** | string | What the record is about: `call.decision`, `call.outcome` or `gap`. |
| `seq` | integer | Position in the journal, dense from 0. |
| `prev_hash` | string | `hash` of the record at `seq - 1`. For `seq` 0: `sha256:` followed by 64 zeros. |
| `ts` | string | Doorward's clock when the record was made: UTC, RFC 3339, exactly three fractional digits, `Z`. |
| `hash` **(added)** | string | The record's own hash, defined below. |

Rules for every member doorward writes:

- A value is a string, an integer between −(2^53 − 1) and 2^53 − 1, a
  boolean, an object or an array. No fractional numbers and no `null`:
  what is absent or unknown is an absent member.
- Member names are lower-case ASCII with underscores.
- A digest is `sha256:` followed by 64 lower-case hexadecimal digits.

## Canonical form

Hashes are taken over the canonical form of a JSON value: RFC 8785 (JSON
Canonicalization Scheme), UTF-8.

RFC 8785 writes every number as the shortest text of its IEEE 754 double.
Two different numbers in a request can therefore share one canonical
text. P-1 closes that: a number has an exact canonical form only if the
value of its text in the request equals the value of the text RFC 8785
writes for it.

| In the request | RFC 8785 writes | Exact? |
|---|---|---|
| `1200`, `1200.0`, `1.2e3` | `1200` | yes: all three are the number 1200 |
| `0.1` | `0.1` | yes |
| `12500.000000000000001` | `12500` | **no** |
| `12345678901234567891` | `12345678901234567000` | **no** |
| `1e400` | (not a double) | **no** |

A value has a canonical form only if all of this holds:

- it is valid JSON in valid UTF-8, with no lone surrogate in any string;
- no object has two members with the same name;
- every number in it is exact in the sense above.

Arguments without a canonical form get no hash and no `logical_op_id`
(fail mode F-4).

## The chain

```
hash = "sha256:" + hex( SHA-256( canonical form of the record without its "hash" member ) )
```

`prev_hash` is inside the hashed content, so a record's hash covers every
record before it. An example with real values is at the end.

## `call.decision`

Written for each attempt, before the call is forwarded (I-3).

| Member | Type | Required | Meaning |
|---|---|---|---|
| `mode` | string | yes | `observe` or `enforce`: the deployment's mode when the attempt arrived. |
| `attempt_id` | string | yes | Names this attempt. Unique in the journal; opaque; at most 64 characters of `a-z`, `0-9` and `_`. |
| `logical_op_id` | string | when the arguments are canonical | Digest of the canonical form of `{"server": …, "tool": …, "arguments": …}`. Absent arguments count as `{}`. The same for every retry of the same call, by any actor. |
| `actor` | object | yes | Who acted. See below. |
| `target` | object | yes | What was called. See below. |
| `request` **(added)** | object | yes | How the message was read. See below. |
| `args` | object | for a `tools/call` that was read | The arguments, redacted. See below. |
| `rule_set_version` | string | when a rule set is loaded | The version the decision was made under. |
| `would_decision` | object | yes | What the rule set says. See below. |
| `enforced_decision` | object | yes | What doorward did. See below. |
| `correlation` | object | no | `traceparent`: the W3C trace context header as received, when it is well-formed. |

### `actor`

| Member | Type | Required | Meaning |
|---|---|---|---|
| `agent` | string | no | The software making the call. |
| `principal` | string | no | The identity the credential names. |
| `on_behalf_of` | string | no | The person the agent acts for. |
| `device` | string | no | The machine the call came from. |
| `grade` | string | yes | `asserted`, `idp-verified`, `idp-verified+mfa`, `device-bound` or `device-bound-hw`. |

An absent member means unknown (I-1). An actor with only `grade` is the
unknown actor. How each member is derived is the attribution spec's (A7).

### `target`

| Member | Type | Required | Meaning |
|---|---|---|---|
| `server` | string | yes | The upstream's name in doorward's configuration. |
| `tool` | string | for a `tools/call` that was read | The tool's name as sent. |
| `operation_tier` | string | with `tool` | `read`, `write`, `critical` or `unreviewed`. |

### `request` (added)

| Member | Type | Required | Meaning |
|---|---|---|---|
| `parse` | string | yes | `ok`; `args_not_canonical` (read, but the arguments have no canonical form); `unparsed` (doorward cannot say what the message asks for). |
| `reason` | string | when `parse` is not `ok` | One of `invalid_json`, `invalid_utf8`, `duplicate_key`, `not_jsonrpc`, `batch`, `too_large`, `number_not_exact`. |
| `method` | string | unless `unparsed` | The JSON-RPC method. |
| `body_sha256` | string | yes | Digest of the request body exactly as received and forwarded (I-8). |

### `args`

| Member | Type | Required | Meaning |
|---|---|---|---|
| `redacted_view` | object | yes | The shape of the arguments without their values. Its exact form is the redaction spec's (A8). |
| `sha256_of_canonical` | string | when the arguments are canonical | Digest of the canonical form of the arguments. |

Full capture, when switched on for a tool, adds a member here; A8
defines it.

### `would_decision` and `enforced_decision`

| Member | Type | Required | Meaning |
|---|---|---|---|
| `effect` | string | yes | `would_decision`: `allow`, `deny`, `approval_required`, `error` (the rules could not be evaluated for this call) or `not_evaluated` (no rule set is loaded). `enforced_decision`: `allow`, `deny` or `approval_required`. |
| `rule_id` | string | when a rule decided | The rule that gave the effect. |
| `reason_code` | string | unless the effect is `allow` or `not_evaluated` | A stable code; the rule spec (A14) keeps the list. |

In observe mode `enforced_decision.effect` is always `allow`. The two
are kept apart so that switching a rule from shadow to enforce changes
one field of future records and nothing else.

## `call.outcome`

Written after an attempt whose `enforced_decision.effect` was `allow`. An
attempt that was refused or held has no outcome record: the decision is
all that happened.

| Member | Type | Required | Meaning |
|---|---|---|---|
| `attempt_id` | string | yes | The attempt this is the outcome of. |
| `forwarded` | boolean | yes | Whether the request was handed to the upstream connection. |
| `outcome` | object | yes | See below. |

| `outcome` member | Type | Required | Meaning |
|---|---|---|---|
| `status` | string | yes | `ok` (a JSON-RPC result); `tool_error` (a result the tool marked as an error); `rpc_error` (a JSON-RPC error); `http_error` (an HTTP status that is not success); `not_sent` (the upstream could not be reached); `unknown` (no complete answer was seen). |
| `upstream_error` | string | no | The class of the error: a JSON-RPC error code or an HTTP status, as text. Never the upstream's message or any result content. |
| `latency_ms` | integer | when an answer was seen | Milliseconds from forwarding to the end of the answer. |

An `allow` decision with no outcome record means the outcome is unknown
(I-6). At most one outcome record exists per attempt.

## `gap`

Written when the journal accepts records again after calls were forwarded
without one (I-5). The gap spec (A10) defines its members; v1 reserves:

| Member | Type | Required | Meaning |
|---|---|---|---|
| `from_ts`, `to_ts` | string | yes | The period during which records could not be written. |
| `unrecorded` | integer | when known | How many calls were forwarded with no decision record. |
| `reason` | string | yes | Why: a stable code. |

## Versions

- `schema_version` is `major.minor`. A minor version may add a kind, a
  member or an enumerated value. It never removes or renames one, never
  changes a meaning, and never changes how a hash is computed.
- Anything else is a new major version.
- Verifying the chain needs no knowledge of kinds or members, so a
  verifier checks the integrity of any record of any version it can
  parse as JSON.
- A verifier keeps golden journals for every version it has ever
  accepted, and passes all of them.

## Export

A journal export is JSON Lines: one record per line, UTF-8, `\n` at the
end of each line, in `seq` order. A line's member order and spacing do
not matter, since hashes are taken over the canonical form.

A complete export starts at `seq` 0. A segment starts later; its first
record's `prev_hash` is then taken on trust unless a checkpoint (A18)
vouches for it, and the verifier says which it was.

## What a verifier checks

For each line, in order, stopping at the first failure and reporting its
line number and `seq`:

1. the line is one JSON object with no duplicate member names;
2. `hash` equals the hash computed as above;
3. `seq` is one more than the previous record's, and `prev_hash` equals
   the previous record's `hash`;
4. for a complete export, the first record has `seq` 0 and the zero
   `prev_hash`.

Then, for the versions and kinds it knows, reported apart from the chain
result:

5. each `call.outcome` follows a `call.decision` with the same
   `attempt_id` whose enforced effect was `allow`, and no attempt has two
   outcomes;
6. `ts` never goes backwards (a warning: order is `seq`'s, not `ts`'s).

A flipped byte, a deleted line and two swapped lines each fail checks 2
or 3 at a stated position.

## Example

[examples/journal-v1.jsonl](examples/journal-v1.jsonl) holds these two
records in canonical form. The request body was, byte for byte:

```
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"create_payment_draft","arguments":{"invoice_id":"inv_7Q2M9X4K","amount":1200,"currency":"EUR"}}}
```

The canonical form of its arguments, hashed into `sha256_of_canonical`:

```
{"amount":1200,"currency":"EUR","invoice_id":"inv_7Q2M9X4K"}
```

The canonical form hashed into `logical_op_id`:

```
{"arguments":{"amount":1200,"currency":"EUR","invoice_id":"inv_7Q2M9X4K"},"server":"invoices","tool":"create_payment_draft"}
```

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

The `redacted_view` here only illustrates; A8 fixes its form, and the
example file is regenerated with it.

## Open questions

1. **One grade or four.** The roadmap's invariant says each of agent,
   principal, on-behalf-of and device has a grade; its field list has one
   `grade` for the actor. Proposed: one grade in v1, the lowest of the
   members present, since Mode A has a single grade anyway; a per-member
   grade can be added in a minor version when Mode C makes them differ.
2. **Which messages get a record.** Only `tools/call`, or every request
   an agent sends (`tools/list`, `resources/read`, `initialize`).
   Proposed: every JSON-RPC request and every unread body; notifications
   and a client's responses are not recorded. Reading a resource is
   access to data too, and `request.method` already tells them apart.
3. **Principal and on-behalf-of.** The glossary's definitions are a
   reading of the roadmap, not its words. They decide what B6 flags as
   "an agent using a person's token directly", so they are the
   maintainer's to confirm before A7.
4. **`body_sha256`.** Added so that an unread message still leaves
   something checkable and so that "the bytes evaluated are the bytes
   forwarded" can be shown. It is a hash of data that may include
   personal data; threat T-8 applies to it as to the argument hash.
5. **Limits on strings an agent controls** (a tool name, a client name):
   the maximum length, and whether a longer one is cut or makes the
   message unread. Proposed: 256 bytes, and unread beyond that, so that a
   record never holds a string that differs from what was sent. Decided
   with A5.
