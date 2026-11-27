# Records

The journal is a sequence of records. Each is a JSON object, stored and
exported as its canonical form (one line each). Package
`internal/domain/record`.

## Every record

| Field | Type | Meaning |
|---|---|---|
| `schema` | integer | `1` |
| `seq` | integer | 1, 2, 3 … with no holes |
| `prev` | hex string | `hash` of the record before; 64 zeros for `seq` 1 |
| `ts` | string | Server time, RFC 3339 UTC with milliseconds |
| `kind` | string | `decision`, `outcome`, `patch`, `trust`, `catalog`, `gap` |
| `hash` | hex string | SHA-256 of the canonical form of the record without `hash` |

A record with unknown members is refused by `Seal` (A later schema only
adds members and raises `schema`.)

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
| `reason` | string | `allowed`, `protocol`, `not_allowed`, `denied_by_rule`, `identity_not_verified`, `unreadable`, `args_not_exact`, `object_invalid`, `rules_stale`; `unauthenticated` when an issuer is configured and the token is missing or invalid (answered `401` before any rule) |
| `enforced` | bool | Whether the server was in enforce mode |
| `forwarded` | bool | Whether doorward decided to send the request upstream; the outcome record says whether it arrived |
| `watch` | array of strings | Observe rules that matched |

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

## Hash and chain

```
hash = hex(SHA-256(canonical(record without "hash")))
```

Verification: every line is canonical, its hash matches, `seq` is the
previous plus one, `prev` is the previous hash.

## Tests

| Kind | Checks |
|---|---|
| Golden | `spec/examples/journal.jsonl` verifies and its hashes match |
| Negative | Changed byte, removed line, swapped lines, wrong `prev`, unknown member: each refused with the position |
| Property | A chain of random records verifies; changing any byte of any line makes it fail |
