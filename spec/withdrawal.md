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

### A request without a connection

Before 2026-07-28 a closed connection is no cancel: the tool server works
on, and the agent fetches the rest of the answer with `GET` and
`Last-Event-ID`. So such a request, except a protocol call, runs on when
its connection ended without its answer and either

- the connection broke, or the agent hung up,
- a proxy gave up waiting (`504`, `524`), or
- the agent was given an event id.

It runs until its answer was fetched, it is stopped, or an hour has passed
since its last connection ended. A cancel the agent sends itself changes
nothing, as a tool server may ignore it. A message of more than 1 MiB is
not read; it is taken for the answer when the stream ends with it.

An agent may leave 10,000 such requests, or 64 MiB of them, for each
person it works for. In enforce mode its next call for that person is then
refused, `too_many_unanswered`: were an old one
forgotten, an agent could shake off a withdrawal. All servers in observe
mode share one such limit, past which requests are not followed.

A `GET` that names an event belongs to the request that event is of:

| The event | The `GET` |
|---|---|
| Of a request that runs | Is forwarded, and ends with that request |
| Of a stopped request | `403`, reason `resume_after_stop` |
| Of an answer or stream that ended | Is forwarded |
| Unknown, within an hour after one of the possible requests was stopped | `403`, reason `resume_after_stop` |
| Unknown otherwise | Is forwarded, and ends with any of the possible requests that runs |

Events are looked up in the session. There an event is of one answer. A
tool server may ignore the session a `GET` names, so the rest is looked up
among the requests to that server of the same agent for the same person,
never of another person. What is found there is not sure:

- The answer counts for no request and ends none, or an agent could have
  a running request taken for an answered one.
- A request whose first events are no longer kept is possible too. So are
  all of the session, agent and person when nobody knows the event.
- Without a session two clients of one person may be given the same event.
  It is not sure when a second request with that `id` is possible.

The refusals hold in enforce mode. Of each answer the last 100 event ids
are kept; of ended and of stopped requests the last 10,000 each. A new
stream and a new request are not affected.

| Cause | Stops a running request when |
|---|---|
| `patch` | It was decided `allow`, its server is in enforce mode now, and the new rule set denies it |
| `event` | Its token is covered by the event, and its server is in enforce mode |
| `token` | Its token is the one asked about, and its server is in enforce mode |

On a server in observe mode the same finding is recorded once per request
as `would_stop` and the request runs on. When the server is put in enforce
mode, running requests are checked against the rules and every event
accepted before. Their `ms` counts from that event.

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
| 1. Close the connections to the tool server that carry its answer. Nothing more of it reaches the agent | At once |
| 2. Tell the tool server, if its MCP version needs telling | 1 s |
| 3. Append the `stop` record; when that fails, keep it and retry (F-14) | |
| 4. Answer the agent, naming the record | 2 s after 2, also when the record is not written yet |

A request that ended before step 1 is not a stop and gets no record.

### Telling the tool server

| MCP version of the request | Signal | `cancel` in the record |
|---|---|---|
| 2026-07-28 and later, no session named, no event id given | The closed connection is the signal | `not_needed` |
| Earlier, none named, or a session or event ids (only earlier versions have them) | `notifications/cancelled` with the request's `id`, `POST`ed with the request's own session, version and credential | `sent` when answered `2xx`, else `failed` |
| Any, for `initialize`, a notification or a `GET` stream | None: MCP does not allow it, or there is nothing to name | `not_needed` |

The message goes where the tool server sent the request on to, if that is
on the same host; it follows no redirect of its own.

A cancel names nothing but the `id`, so in enforce mode a request whose
`id` runs in its session is refused, `id_in_use`; MCP forbids to use one
twice. Without a session a tool server that keeps one id space for all
agents may stop another agent's request with the same id.

### Answering the agent

`<why>` is `revoked` for a patch, an event and a token, in the sense of an
MCP proposal for ended streams: a new token from the same grant is not
expected to help, and the agent should not ask its user for more rights.

| When | The agent gets |
|---|---|
| Before the answer began, `tools/call` | `200`, result with `isError` and the text `doorward: stopped (<why>), record <seq>` |
| Before the answer began, other request | `200`, JSON-RPC error `-32001` with the same text |
| Before the answer began, notification or stream | `403` |
| In an event stream | The same result or error as a last event, then the end |
| In an event stream of `subscriptions/listen` | `notifications/cancelled` naming that request, then the end |
| In an event stream opened with `GET` | The end |
| In a `GET` that fetches the rest of a stopped answer | The stopped request's result or error, as a last event; the end alone if the `GET` names another session, where the `id` may be another request's |
| In any other answer | The connection is broken off, so that a cut answer cannot pass for a whole one |

An event that was passed on in part is ended with the event name `cut`,
which no MCP client reads as a message. A compressed event stream cannot
be added to and is broken off.

While the record cannot be written the text says `record pending, attempt
<attempt>` instead.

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
| Token found inactive | 5 s | Asked every 2 s, 64 tokens at a time. Kept while (tokens of running requests ÷ 64) × (time of one answer) stays below 2 s: 6,400 tokens at 20 ms, 420 at 300 ms. Past that the log says so, and only agents and people with many tokens wait |

Tokens are asked about in turns: each agent has a turn, in it each of its
people, and of those the token asked about longest ago. A round takes no
new token after 2 s; those left out come first in the next one.

Nothing an agent sends holds up a withdrawal: patches, events and stop
records have database connections of their own, and running requests are
checked before anything else is written about an accepted patch.

A dead database connection adds up to 2 s for a patch accepted elsewhere
(F-20). An instance that is told to end goes on checking while its last
requests run.

`ms` of the `stop` record holds the measured time, from `withdrawn` to
`at`. Between instances it includes the difference of their clocks.

## What a record says and does not say (W-5)

It says what doorward did: it closed its connection, it sent a cancel,
the tool server accepted the cancel message. It never says the tool
server stopped: a server may ignore both and finish the work.

## What a withdrawal does not reach

| Work | Why |
|---|---|
| A tool server that ignores the closed connection and the cancel | Doorward has no other hold on it |
| A call that asked to run as a task (MCP 2025-11-25): it is answered at once and works on under the task's id | Doorward follows requests, not tasks. Fetching the task's result is a new request and is decided by the rules in force |
| Requests of an instance that ended or crashed | What runs is kept in memory. An agent that fetches the rest from another instance gets it if the rules allow a stream |

## Tests

A1 to A15 of the task: a call stopped by a deny and by a revoke, on this
and another instance, in the gap between deciding and forwarding, with
the journal down; calls that must survive token expiry, grant expiry and
1,000 unrelated patches; the cancel per MCP version; events forged,
misaddressed and repeated; streams; an answer fetched in parts, by the
right event, an invented one and from another session.
