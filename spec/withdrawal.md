# Withdrawal

What happens to a running request when the right behind it is taken away.
Packages `internal/app/gateway` (which requests, when, the record),
`internal/domain/policy` (the re-decision) and `internal/adapter/httpgw`
(closing, cancelling, answering).

Status: **proposed**, with W-1 to W-6 of [invariants.md](invariants.md).

## What is a withdrawal

| Cause | Accepted when |
|---|---|
| `patch` | The `patch` record is in the journal (R-6) |
| `event` | A security event from the identity provider passed every check of [identity.md](identity.md) |
| `token` | The provider answered that a token is not active before that token's own `exp` |

Not a withdrawal: a token, a grant or a guardian patch that expires; a
changed catalog; a rule set or a provider that cannot be reached (W-2).

## Which requests stop

A request is running from before it is forwarded until its answer ended.

| Cause | Stops a running request when |
|---|---|
| `patch` | It was decided `allow`, its server is in enforce mode now, and the new rule set denies it |
| `event` | Its token is covered by the event, and its server is in enforce mode |
| `token` | Its token is the one asked about, and its server is in enforce mode |

On a server in observe mode the same finding is recorded once per request
as `would_stop` and the request runs on.

A running request is decided again with what was recorded of it: agent,
grade, server, operation, object, tier. An `allow` rule counts if it was
live when the request was first decided, so an expired grant stops
nothing. A `deny` rule counts if it is live now, so a deny that has run
out stops nothing.

## No gap between deciding and tracking

1. The gateway notes how many rule changes and events it has seen, then
   decides and records.
2. It adds the request to the running ones, and in the same step reads
   what changed since 1.
3. If anything did, it decides again before forwarding.

Every change is added to the seen ones, and the running requests listed,
in one step too. So a change meets a request in one of the two places.
Requests are told apart by `attempt`, never by the JSON-RPC `id`, which
clients choose.

## Stopping

In this order, for each request on its own, with no lock held:

| Step | Limit |
|---|---|
| 1. Close the connection to the tool server. Nothing more of its answer reaches the agent | At once |
| 2. Tell the tool server, if its MCP version needs telling | 1 s |
| 3. Append the `stop` record; when that fails, keep it and retry (F-14) | |
| 4. Answer the agent, naming the record | 2 s after 2, also when the record is not written yet |

A request that ended before step 1 is not a stop and gets no record.

### Telling the tool server

| MCP version of the request | Signal | `cancel` in the record |
|---|---|---|
| 2026-07-28 and later, no session named | The closed connection is the signal | `not_needed` |
| Earlier, none named, or a session named (only earlier versions have them) | `notifications/cancelled` with the request's `id`, `POST`ed with the request's own session, version and credential | `sent` when answered `2xx`, else `failed` |
| Any, for `initialize`, a notification or a `GET` stream | None: MCP does not allow it, or there is nothing to name | `not_needed` |

### Answering the agent

`<why>` is `insufficient_authorization` for a patch and `revoked` for an
event or a token, words shared with an MCP proposal for ended streams.

| When | The agent gets |
|---|---|
| Before the answer began, `tools/call` | `200`, result with `isError` and the text `doorward: stopped (<why>), record <seq>` |
| Before the answer began, other request | `200`, JSON-RPC error `-32001` with the same text |
| Before the answer began, notification or stream | `403` |
| In an event stream | The same result or error as a last event, then the end |
| In an event stream of `subscriptions/listen` | `notifications/cancelled` naming that request, then the end |
| In an event stream opened with `GET` | The end |
| In any other answer | The connection is broken off, so that a cut answer cannot pass for a whole one |

An event that was passed on in part is ended with the event name `cut`,
which no MCP client reads as a message. A compressed event stream cannot
be added to and is broken off.

While the record cannot be written the text says `record pending, attempt
<attempt>` instead.

### Resuming

Before 2026-07-28 a client may reopen a broken stream with `GET` and
`Last-Event-ID` and receive what it missed. After a stop, the gateway
refuses such a `GET` in the same session with `403`, reason
`resume_after_stop`, for as long as the server is in enforce mode and
this instance remembers the stop (the last 10,000 sessions). Without a
session the refusal covers the agent on that server. Opening a new
stream and sending a new request are not affected.

## Streams

A `deny` rule with `ops` `["*"]` and no `objects` also denies `GET`
streams and `subscriptions/listen`, running and new. Other protocol calls
stay allowed. A deny of named operations, or one with objects, does not
touch streams.

## Limits (W-3)

| Withdrawal | Stopped within | Made of |
|---|---|---|
| Patch accepted by this instance | 1 s | The check runs at once |
| Patch accepted by another instance or the CLI | 3 s | Read every 2 s |
| Event at the provider | 5 s | Asked every 1 s; other instances read it every 1 s |
| Token found inactive | 5 s | Asked every 2 s |

A dead database connection adds up to 2 s for a patch accepted elsewhere
(F-20). An instance that is told to end goes on checking while its last
requests run.

`ms` of the `stop` record holds the measured time, from `withdrawn` to
`at`. Between instances it includes the difference of their clocks.

## What a record says and does not say (W-5)

It says what doorward did: it closed its connection, it sent a cancel,
the tool server accepted the cancel message. It never says the tool
server stopped: a server may ignore both and finish the work.

## Tests

A1 to A15 of the task: a call stopped by a deny and by a revoke, on this
and another instance, in the gap between deciding and forwarding, with
the journal down; calls that must survive token expiry, grant expiry and
1,000 unrelated patches; the cancel per MCP version; events forged,
misaddressed and repeated; streams.
