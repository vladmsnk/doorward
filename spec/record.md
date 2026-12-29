# Records

The journal is a sequence of records. Each is a JSON object, stored and
exported as its canonical form (one line each). Package
`internal/domain/record`.

## Every record

| Field | Type | Meaning |
|---|---|---|
| `schema` | integer | `1`; `2` for `stop` and `signal`; `3` for a `decision` with `targets` or `check` and an `outcome` with `answer` |
| `seq` | integer | 1, 2, 3 … with no holes |
| `prev` | hex string | `hash` of the record before; 64 zeros for `seq` 1 |
| `ts` | string | Server time, RFC 3339 UTC with milliseconds. Of a refusal recorded after its answer, the time of the decision: it may be earlier than the `ts` before it |
| `kind` | string | Schema 1: `decision`, `outcome`, `patch`, `trust`, `catalog`, `gap`. Schema 2: `stop`, `signal` |
| `hash` | hex string | SHA-256 of the canonical form of the record without `hash` |

A record with unknown members is refused by `Seal` (A later schema only
adds members and raises `schema`.)

Schema 2 (proposed) adds two kinds and changes none: a schema 1 record is
written and read as before, and each kind belongs to one schema.

## `decision`: one per request, written before it is forwarded

| Field | Type | Meaning |
|---|---|---|
| `attempt` | string | 16 hex characters; links the outcome |
| `server` | string | Configured server name |
| `method` | string | JSON-RPC method, or the HTTP method for a stream request |
| `op` | string | Operation; empty when unreadable |
| `object` | string | Present when the catalog names an object argument and it is a string |
| `tier` | string | `read`, `write`, `critical`, `protocol`, `unconfirmed` |
| `readable` | bool | Whether the body was read |
| `unreadable` | string | Reason when not: `invalid_json`, `duplicate_key`, `batch`, `not_request`, `too_large`, `invalid_utf8`, `header_mismatch` |
| `actor` | object | `agent`, `principal`, `client`, `grade` |
| `args` | object | `shape` and `sha256`; or `shape` and `withheld` (reason) |
| `rules` | hex string | Rule set version the decision was made under |
| `effect` | string | `allow` or `deny` |
| `rule` | string | Deciding rule id; empty for default deny and protocol |
| `reason` | string | `allowed`, `protocol`, `not_allowed`, `denied_by_rule`, `identity_not_verified`, `unreadable`, `args_not_exact`, `object_invalid`, `call_not_read`, `denied_by_model`, `needs_person`, `model_unavailable` (checker.md), `rules_stale`, `provider_unreachable` (F-15), `resume_after_stop`, `too_many_unanswered`, `id_in_use` (withdrawal.md), `answer_unchecked` (answers.md); `unauthenticated` when an issuer is configured and the token is missing or invalid, `token_revoked` when the provider withdrew it (both answered `401` before any rule, grade `asserted`) |
| `enforced` | bool | Whether the server was in enforce mode |
| `forwarded` | bool | Whether doorward decided to send the request upstream; the outcome record says whether it arrived |
| `watch` | array of strings | Observe rules that matched |
| `targets` | array | Schema 3, only when the call does more than one thing: `op`, `tier`, `object` of each |
| `check` | object | Schema 3, only when a model looked or a person had approved the call: `verdict` (`pass`, `deny`, `ask`, `failed`, `approved`), `model`, `reason`, `task` (SHA-256), `ms` |

`shape` replaces every value by its type: `"string"`, `"number"`,
`"boolean"`, `"null"`, an object of shapes, or an array holding the shape
of its first element. Deeper than 8 levels is `"object"` or `"array"`.
An object keeps at most 256 members (the rest are counted under `"…"`),
and a shape at most 4096 values (`"truncated"` past that).

## `outcome`: one per forwarded request, after its answer

| Field | Type | Meaning |
|---|---|---|
| `attempt` | string | The decision's attempt |
| `status` | string | `ok`, `error` (HTTP status 4xx/5xx or JSON-RPC error or `isError`), `unknown` (no complete answer) |
| `http` | integer | Upstream status; 0 when none |
| `ms` | integer | Milliseconds from forward to end of answer |
| `answer` | object | Schema 3, only when the answer's things were looked at (answers.md): `effect` (`passed`, `withheld`, `would_withhold`), `reason`, `things` (how many were read, all of them), and of the first one not allowed `op`, `object` and the denying `rule` |

## `patch`: one per accepted patch, before it takes effect

| Field | Type | Meaning |
|---|---|---|
| `digest` | hex string | SHA-256 of the canonical patch |
| `jws` | string | The signed patch, compact JWS |
| `kid` | string | Signing key |
| `class` | string | The patch class |
| `rules_before`, `rules_after` | hex string | Rule set versions |

## `trust`: the signing keys in force

Written at start when the configured keys differ from the last `trust`
record. Patches are checked against the latest one.

| Field | Type | Meaning |
|---|---|---|
| `keys` | array | `kid`, `role` (`human` or `guardian`), `classes`, `public_key` (Ed25519, base64url), `max_ttl_s`, `retired_after` (omitted when 0) |

## `catalog`: what a server says it offers

Written when a `tools/list` answer differs from the server's last one.

| Field | Type | Meaning |
|---|---|---|
| `server` | string | Server name |
| `tools` | array | `name`, `digest` (SHA-256 of the canonical tool description), `read_only`, `destructive` (the MCP annotation hints) |

## `gap`: calls forwarded without a record (observe only)

| Field | Type | Meaning |
|---|---|---|
| `missed` | integer | Count |
| `from`, `to` | string | First and last missed time |

## `stop`: one per running request that lost its right (schema 2)

| Field | Type | Meaning |
|---|---|---|
| `attempt` | string | The decision's attempt |
| `action` | string | `stopped`; `would_stop` on a server in observe mode, where the request ran on |
| `cause` | string | `patch`, `event`, `token` |
| `source` | string | What withdrew the right: the patch's `digest` or the event's `jti`; empty for a token check |
| `rules` | hex string | For a patch, the rule set version it produced; else the version in force |
| `rule` | string | The denying rule's id; empty when no rule allows the request any more, and for an event or a token check. `rule` and `reason` are of the request decided under `rules` |
| `reason` | string | The reason of the new decision, as in `decision`; `token_revoked` for an event or a token check |
| `withdrawn` | string | When the withdrawal was accepted: the `ts` of the patch record; when the event was accepted; when the provider's answer arrived |
| `at` | string | When doorward stopped the request, or would have |
| `ms` | integer | Milliseconds from `withdrawn` to `at`, at least 0 |
| `connection` | string | What doorward did with its connection to the tool server: `closed`; `never_opened` when the request was stopped before it was forwarded; `not_open` when the request ran on without one (withdrawal.md); `left_open` for `would_stop` |
| `cancel` | string | `sent`: the tool server took the cancel message; `failed`: it did not; `not_needed`: none was due (withdrawal.md) |
| `answer` | string | What the agent had of the tool server's answer: `none`, `partial`, `complete` |
| `messages` | integer | Whole messages of an event stream passed on before the stop; 0 for any other answer |

`ts` is later than `at`: the stop comes first, the record second. The
`outcome` record of the request still follows. Neither says what the tool
server did next (W-5).

## `signal`: one per accepted security event (schema 2)

| Field | Type | Meaning |
|---|---|---|
| `jti` | string | The event's id |
| `issuer` | string | The provider that signed it |
| `event` | string | `session-revoked`, `account-disabled`, `account-purged` |
| `session` | string | The session it names; empty when it names a person |
| `subject` | string | The person (`sub`) it names; empty when it names only a session |
| `before` | string | For a person: tokens issued at or before this time are covered |
| `sha256` | hex string | SHA-256 of the signed event as received |

The event itself is not kept: it may hold an e-mail address or a reason
text, and a record cannot be erased.

## Hash and chain

```
hash = hex(SHA-256(canonical(record without "hash")))
```

Verification: every line is canonical, its hash matches, `seq` is the
previous plus one, `prev` is the previous hash.

## Tests

| Kind | Checks |
|---|---|
| Golden | `spec/examples/journal.jsonl` verifies and its hashes match; `journal-withdrawal.jsonl` holds the schema 2 kinds, `journal-checked.jsonl` the schema 3 decisions and outcomes; the two schema 1 files never change |
| Negative | Changed byte, removed line, swapped lines, wrong `prev`, unknown member: each refused with the position |
| Property | A chain of random records verifies; changing any byte of any line makes it fail |
