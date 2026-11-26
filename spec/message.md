# Reading a message

What the gateway reads from an MCP request. The bytes it forwards are the
bytes it received (I-8); this reads a copy. Package
`internal/domain/message`.

Target: MCP Streamable HTTP, protocol versions 2025-06-18, 2025-11-25 and
2026-07-28 (checked against the schemas in modelcontextprotocol/modelcontextprotocol).

## Request kinds

| HTTP | Body | Read as |
|---|---|---|
| `POST` | One JSON-RPC 2.0 request or notification | `method`; for `tools/call` also `params.name` and `params.arguments` |
| `POST` | One JSON-RPC response (client answering a server request) | operation `rpc:response`, tier `protocol` |
| `GET` | None | operation `rpc:stream`, tier `protocol` |
| `DELETE` | None | operation `rpc:session_end`, tier `protocol` |
| `GET` or `DELETE` with a body, any other method | | unreadable, `not_request`: a body nobody read must not reach a server that might run it |

## Operation and tier

| Method | Operation | Tier |
|---|---|---|
| `tools/call` | `params.name` | from the catalog |
| `initialize`, `server/discover`, `ping`, `tools/list`, `notifications/*`, `completion/complete`, `logging/setLevel`, `subscriptions/listen` | `rpc:<method>` | `protocol` |
| any other | `rpc:<method>` | from the catalog, so `unconfirmed` unless confirmed |

`resources/*` and `prompts/*` read data and are not protocol: they need a
rule like any tool. So do `tasks/*`: with the gateway's credential the
server sees one identity for every agent, and could let one agent read or
cancel another's tasks.

## Unreadable

| Body | Reason |
|---|---|
| Not JSON, or JSON the canonical encoder refuses for syntax | `invalid_json` |
| Invalid UTF-8 | `invalid_utf8` |
| Duplicate member names anywhere, also names equal under Unicode simple case folding (`method` and `Method`, `params` and `param\u017f`): upstreams built on `encoding/json` and similar read them as one | `duplicate_key` |
| A member of the envelope (`jsonrpc`, `id`, `method`, `params`, `result`, `error`) or of `params` (`name`, `arguments`, `uri`) spelt in another case | `not_request` |
| A JSON array (batch, removed from MCP in 2025-06-18) | `batch` |
| Not an object with `"jsonrpc":"2.0"` and a string `method` (or a response) | `not_request` |
| `tools/call` without a string `params.name` | `not_request` |
| Longer than 4 MiB | `too_large` |
| An `Mcp-Method` header that differs from `method`, or an `Mcp-Name` header (plain or `=?base64?…?=`) that differs from `params.name`, or `params.uri` when there is no name, (2026-07-28) | `header_mismatch` |

An unreadable message is forwarded untouched in observe mode and refused
in enforce mode (I-9).

## Arguments

`params.arguments` gets a shape and, when every number in it is exact, the
SHA-256 of its canonical form. Otherwise `withheld: number_not_exact`, and
enforce mode refuses the call (P-1).

## Tests

Table tests for every row; a fuzz target: no panic, and every input is
either read or has exactly one reason.
