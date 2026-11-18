# Reading a message

What doorward reads from an MCP request body in order to record it.
Package `internal/domain/message`. The body itself is forwarded as
received; only a copy is read.

## Which bodies get a record

| Body | Record |
|---|---|
| A request: `method` and `id` | yes |
| A body doorward cannot read | yes, as `unparsed` with a reason |
| A notification: `method`, no `id` | yes, read like a request. A server may run a `tools/call` sent without an `id` |
| A client's response: `result` or `error`, no `method` | no |

Requests without a body (opening a stream, ending a session) get no record.

## Unreadable bodies

| Body | `request.reason` |
|---|---|
| Not JSON | `invalid_json` |
| Not valid UTF-8, or a lone surrogate escape | `invalid_utf8` |
| Two members with the same name, anywhere in the body | `duplicate_key` |
| An array | `batch` |
| Not an object; `jsonrpc` is not `"2.0"`; `method` is not a string; neither `method` nor `result` nor `error` | `not_jsonrpc` |
| A member that is `jsonrpc`, `method`, `id`, `params`, `result` or `error` in another case, such as `Method` or `ID`; in a `tools/call`, a member of `params` that is `name` or `arguments` in another case | `not_jsonrpc` |
| Nested more than 128 deep; a method or tool name over 256 bytes; over the size limit | `too_large` |

A body over the size limit is not read at all, so its record has no
`request.body_sha256`.

## What is read from a request

| Member | Goes to |
|---|---|
| `method` | `request.method` |
| `params.name` of a `tools/call`, if it is a non-empty string | `target.tool` |
| `params.arguments` of that call, in its exact text | the redacted view and both hashes |

Member names are matched exactly. A name in another case is never read as
the member, and it makes the body unreadable: Go's `encoding/json` and
ASP.NET Core by default ignore case, so such an upstream would read a
different message than the record says. "Another case" is Unicode simple
case folding, so `paramſ` counts.

A `tools/call` whose arguments have a number that is not exact keeps its
tool and its redacted view; `request.parse` is `args_not_canonical` and
both hashes are absent.

## Decided by this spec

| Question | Answer |
|---|---|
| Record only `tools/call`, or every request? | Every request. Reading a resource is access too |
| Record notifications? | Yes. Leaving them out would let a call without an `id` pass unrecorded. The cost is a record for each `notifications/…` message |
| A name longer than 256 bytes | The body is unreadable. A record never holds a cut-off name |
| A body over the size limit | Recorded without a body hash; the hash would need the whole body before forwarding |
