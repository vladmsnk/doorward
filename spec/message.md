# Reading a message

What the gateway reads from an MCP request. The bytes it forwards are the
bytes it received (I-8); this reads a copy. Package
`internal/domain/message`.

Target: MCP Streamable HTTP, protocol versions 2025-06-18 and 2025-11-25.

## Request kinds

| HTTP | Body | Read as |
|---|---|---|
| `POST` | One JSON-RPC 2.0 request or notification | `method`; for `tools/call` also `params.name` and `params.arguments` |
| `POST` | One JSON-RPC response (client answering a server request) | operation `rpc:response`, tier `protocol` |
| `GET` | None | operation `rpc:stream`, tier `protocol` |
| `DELETE` | None | operation `rpc:session_end`, tier `protocol` |

## Operation and tier

| Method | Operation | Tier |
|---|---|---|
| `tools/call` | `params.name` | from the catalog |
| `initialize`, `ping`, `tools/list`, `notifications/*`, `completion/complete`, `logging/setLevel` | `rpc:<method>` | `protocol` |
| any other | `rpc:<method>` | from the catalog, so `unconfirmed` unless confirmed |

`resources/*` and `prompts/*` read data and are not protocol: they need a
rule like any tool.

## Unreadable

| Body | Reason |
|---|---|
| Not JSON, or JSON the canonical encoder refuses for syntax | `invalid_json` |
| Invalid UTF-8 | `invalid_utf8` |
| Duplicate member names anywhere | `duplicate_key` |
| A JSON array (batch, removed from MCP in 2025-06-18) | `batch` |
| Not an object with `"jsonrpc":"2.0"` and a string `method` (or a response) | `not_request` |
| `tools/call` without a string `params.name` | `not_request` |
| Longer than 4 MiB | `too_large` |

An unreadable message is forwarded untouched in observe mode and refused
in enforce mode (I-9).

## Arguments

`params.arguments` gets a shape and, when every number in it is exact, the
SHA-256 of its canonical form. Otherwise `withheld: number_not_exact`, and
enforce mode refuses the call (P-1).

## Tests

Table tests for every row; a fuzz target: no panic, and every input is
either read or has exactly one reason.
