# Gateway

The HTTP front doorward puts before each configured server. Packages
`internal/app/gateway` (the steps) and `internal/adapter/httpgw`
(HTTP).

## Paths

| Path | Does |
|---|---|
| `/mcp/<server>` | MCP Streamable HTTP for that server. Any other server name is `404` and not forwarded (P-2) |
| `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp/<server>` | RFC 9728 metadata, when an issuer is configured |
| `/healthz` | `200` and the rule set version in force while the journal accepts appends and no record waits to be written, else `503` |

## Rule set

The gateway re-reads `patch` and `trust` records every 2 s, so a patch
accepted by another instance or with `doorward patch submit` takes effect
within 2 s; `/healthz` shows when. Each change is checked against the
running requests ([withdrawal.md](withdrawal.md)).

## Steps for one request

1. Read the body, at most 4 MiB plus one byte. Keep the exact bytes (I-8).
2. Read the message (message.md) and the actor (identity.md).
3. Read what the call does and on which objects, asking the server where
   the confirmation says so (catalog.md).
4. Decide by the rules (rules.md); a call they allow may be put to a
   model (checker.md).
5. Append the `decision` record, with a 2 s deadline (R-5). A refusal is
   answered first and appended after, up to 64 in one append (R-5a,
   proposed); its `ts` is when it was decided. These are still recorded
   first: what the model held back, for a person approves it by its number;
   a request over 64 KiB. With 1024 waiting, a refusal waits for a place.
6. Forward or refuse, by mode:

| Situation | Observe | Enforce |
|---|---|---|
| Decision `allow` | Forward | Forward |
| Decision `deny` | Forward | Refuse |
| Append failed | Forward; count a gap (I-5) | Refuse with `503`; a refusal stays the answer it was, and its record waits |

7. Track the request, and decide again if anything changed since step 4
   ([withdrawal.md](withdrawal.md)). Then stream the answer back
   unchanged, after its things were looked at where the confirmation
   describes them ([answers.md](answers.md)); for a `tools/list` answer,
   read a copy for the catalog.
8. Append the `outcome` record. A stopped request's is `unknown`.

## Refusal

| Request | Answer |
|---|---|
| `tools/call` | `200`, JSON-RPC result `{"content":[{"type":"text","text":"doorward: denied (<reason>), record <seq>"}],"isError":true}` with the request's `id`; `record pending, attempt <id>` while the record is not written |
| Other request | `200`, JSON-RPC error code `-32001`, message `doorward: denied (<reason>)` |
| Notification, response, `GET`, `DELETE` | `403` |
| Unreadable | `400`, JSON-RPC error `-32700`, `id` null |
| Journal down | `503` |
| No valid token, or a withdrawn one, issuer configured | `401` (identity.md) |
| Provider not answering for 30 s, enforce mode | `503` (F-15) |
| `GET` for the rest of a stopped answer | `403` (withdrawal.md) |

## Headers

| Header | Upstream gets |
|---|---|
| `Authorization` | Observe, or no credential configured: the agent's, unchanged (I-10). Enforce with a credential configured: removed, replaced by the configured credential. Observe with `observe_with_credential` (proposed, I-10a): the same as enforce |
| `Doorward-Task` | Removed: it is for doorward (checker.md) |
| `Accept-Encoding` (proposed) | `identity` on a `GET` and on a request that may need a cancel (withdrawal.md): doorward has to read their event ids. Else unchanged |
| Every other header | Unchanged |
| Hop-by-hop headers | Removed (RFC 9110 section 7.6.1) |
| `X-Doorward-Internal`, `X-Doorward-Agent` | Removed from the request; set by the gateway for its own tool server only |

A request with more than one `Authorization` header is refused with
`400`. The agent's query string is not forwarded: the upstream gets the
configured URL, query included, and nothing a request chose (P-2).

The credential comes from an environment variable or file named in the
configuration. It never appears in a record or a log (I-10).

## Observing with the gateway's credential (proposed)

Agents that sign in at the company's identity provider hold no token the
tool server knows, so observe mode as in I-10 gets them `401` from the
server and shows nothing to grant. `observe_with_credential` on a server
sends the configured credential in observe mode too.

| While such a server is observed | |
|---|---|
| Who gets in | Every agent with a verified token for this server; without one, `401` |
| What it can do | Everything the credential can: the decision is recorded and stops nothing |
| Journal down, or provider silent | As observe mode: forwarded (I-5), now with the credential |
| Refused at start | The setting without `identity`, or without a credential |

## Tests

The mode table end to end with a fake upstream; byte-for-byte forwarding;
a failing journal in each mode; refusals for each request kind; the
credential absent from every record and log line.
