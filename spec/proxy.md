# Pass-through proxy

Mode A over HTTP: every request goes to the one configured upstream as it
arrived, after a copy of its body was handed over to be recorded. Adapter
`internal/adapter/mcpproxy`, command `doorward serve`.

## What happens to a request

| Step | Detail |
|---|---|
| 1. Read | The body of a `POST`, up to the size limit (4 MiB by default) |
| 2. Record | The copy goes to the use case, which writes the decision record |
| 3. Forward | The same bytes go to the upstream. This happens whether or not step 2 succeeded |
| 4. Answer | The upstream's status, headers and body go back as they come, streams included, without buffering |

Other methods (`GET` to open a stream, `DELETE` to end a session) are
forwarded without a record.

## What is unchanged, and what is not

| Part | Forwarded |
|---|---|
| Body | Byte for byte, also when it is unreadable or over the size limit |
| `Authorization` and every other end-to-end header | Unchanged |
| `X-Forwarded-*`, `Forwarded` | Unchanged; doorward adds none of its own |
| `Accept-Encoding` | Unchanged; doorward neither adds it nor decompresses the answer |
| Path and query | Appended to the upstream's base URL |
| `Host` | Replaced by the upstream's host |
| `Origin` | Unchanged. Refusing a web page's request (DNS rebinding) stays the tool server's job, as MCP asks of it; doorward does not check `Host` or `Origin` on this address |
| Hop-by-hop headers (`Connection`, `Keep-Alive`, `TE`, …) | Per connection, as HTTP requires |

## Rules

| Rule | Detail |
|---|---|
| One destination | The upstream comes from the configuration. Nothing in a request can change it |
| Nothing is logged from a request | No header, no body, no query. A log line says what failed, not what was sent |
| Record failure | The call is forwarded; one error line is logged, with the number of calls forwarded without a record since the start. Gap records come with A10 |
| Upstream failure | The client gets 502 and a fixed text |
| TLS to the upstream | Certificates are verified |

## `doorward serve`

| Flag | Meaning | Default |
|---|---|---|
| `--upstream URL` | Base URL of the MCP server, `http` or `https` | required |
| `--server NAME` | The upstream's name in records | required |
| `DOORWARD_DATABASE_URL`, or `--database-url URL` | The PostgreSQL database of the journal. Prefer the variable: a flag shows in the process list | required |
| `--listen ADDR` | Where doorward listens | `127.0.0.1:8080` |
| `--max-body-bytes N` | Size limit for reading a body | `4194304` |
| `--ui-listen ADDR` | Where the audit pages are served; empty for nowhere | `127.0.0.1:8081` |
| `DOORWARD_UI_PASSWORD` | Password of the audit pages; needed when they are not on a loopback address | none |

Doorward does not start without a valid upstream, without its database,
or if the journal does not verify. The database URL is never printed.

## Not included

Outcome records, several upstreams, TLS on the listening
side, a health endpoint, counting unrecorded calls for a gap record.

## Open: tool servers protected by OAuth

A client binds its token to the URL it was configured with. Through
doorward that URL is doorward's, while the upstream's
`/.well-known/oauth-protected-resource` still names the upstream, since
doorward passes it through unchanged. A client that checks the two against
each other will refuse to log in.

Not tested yet with Claude Code and VS Code. Servers with a static API key
are not affected.
