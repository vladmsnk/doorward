# Doorward

[![CI](https://github.com/vladmsnk/doorward/actions/workflows/ci.yml/badge.svg)](https://github.com/vladmsnk/doorward/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Doorward is a self-hosted layer between AI agents and a financial firm's
own tools** (MCP servers first). For every agent call it records, with
evidence the firm can verify itself: who acted and on whose behalf, what
they tried to do, what the rule said, and what happened.

Apache-2.0 · Go · **Status: restarted.** Doorward is being rebuilt on a
new plan ([roadmap](docs/ROADMAP.md)). Today `doorward serve` forwards
every call to one MCP server, records it first in a PostgreSQL journal
that refuses changes, and shows the audit in a web UI. Nothing is blocked
yet. The earlier implementation is
in the history up to commit `b10976c`.

## The promise

Every agent call that passes through doorward is:

1. **attributed**: agent, principal, on whose behalf, device, each with a
   grade saying how it was proven;
2. **evaluated** by a deterministic, versioned rule set whose version is
   stamped on the record;
3. **appended to a hash-chained journal** before the call's outcome is
   returned to the agent.

In enforce mode a call that cannot be recorded is not executed. The
journal is the evidence; everything else is a view of it.

## Three modes on one core

| Mode | What it does | What changes for agents |
|---|---|---|
| **A: Observe** | Forwards every call unchanged and records it. An inventory and a "would have been denied" report come from the journal. | Nothing: one URL swap |
| **B: Gateway enforcement** | Validates the token of the firm's own identity provider, injects the upstream credential, and enforces the rules that were recorded in shadow, one class at a time. | A refused call comes back as a tool error |
| **C: Endpoint sidecar** | Adds device-bound proof of possession and covers local stdio servers. | Agents talk to a local sidecar |

The record schema, the rule engine and the journal are the same in all
three. Mode A is built first.

## What doorward does not do

- It does not detect prompt injection or guard a model. It bounds what a
  manipulated agent can do.
- It is not an identity provider or an OAuth authorization server: it
  uses the one the firm already runs.
- It is not a full MCP gateway, a general policy language, or a hosted
  service.
- It sees only calls that pass through it.
- It produces evidence. The firm remains responsible for compliance.

## Quick start

A demo tool server (`demo-invoices`, three tools over invented invoices)
with doorward in front of it and PostgreSQL behind it. Nothing here
touches a real system. Needs Docker and `curl`.

```sh
git clone https://github.com/vladmsnk/doorward && cd doorward
make demo
```

It starts PostgreSQL, the demo server and doorward, and sends ten
messages as two different agents. Then open the audit:

**http://127.0.0.1:8081** · user `doorward` · password `demo`

| Page | Shows |
|---|---|
| Inventory | Which agents, acting for whom, called which tools, and how often |
| Calls | Each call, newest first. Arguments appear by shape, never by value |
| A record | One journal record in full, with its hash |
| Verify | A check of every record from the first |
| Export | The journal as a file, for `doorward verify` or any other checker |

The last demo message is deliberately ambiguous, with two tool names;
doorward forwards it untouched and lists it as unreadable.

| To see | Do |
|---|---|
| The journal refuses changes | `docker compose exec postgres psql -U doorward -c "DELETE FROM doorward_journal"` |
| No argument values are stored | Download the export and search it for `DE02120300000000202051`, the IBAN the demo sends |
| The credential is not stored | Search the export for `Bearer` |
| A changed export is caught | Change one character in the downloaded file and run `doorward verify` on it |

**Your own MCP client**

The demo server accepts any bearer token. Point the client at
`http://127.0.0.1:8080/mcp` instead of the server:

```sh
claude mcp add --transport http invoices http://127.0.0.1:8080/mcp --header "Authorization: Bearer demo"
```

```json
{ "servers": { "invoices": { "type": "http", "url": "http://127.0.0.1:8080/mcp", "headers": { "Authorization": "Bearer demo" } } } }
```

The second is VS Code's `.vscode/mcp.json`. The demo has been run with
`curl` only; these two clients have not been tried against it yet.

**Your own tool server**

```sh
export DOORWARD_DATABASE_URL='postgres://doorward:…@db.internal.example/doorward'
doorward serve --upstream https://tools.internal.example --server invoices
```

The audit is then at `http://127.0.0.1:8081` on the machine doorward runs
on. To serve it elsewhere, set `--ui-listen` and `DOORWARD_UI_PASSWORD`.

Then swap the server's URL in the client's configuration for doorward's,
keeping the path. Outside production first: doorward is an extra hop, and
a tool server that logs clients in with OAuth may not work through it yet.

## Documentation

- [Roadmap](docs/ROADMAP.md): the plan, step by step, with its gates
- [Specifications](spec/README.md): the invariants, the threat model, the fail modes, the record schema
- [How the code is organized](docs/architecture.md): the layers and the rule between them
- [Releases](docs/releases.md): how a release is signed and verified
- [Contributing](CONTRIBUTING.md): how code is written and reviewed here

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Every commit is signed off under the
[Developer Certificate of Origin](DCO).

Development is AI-assisted: much of the code is written with Claude Code.
Every commit is authored and signed off by a human maintainer, who answers
for it (see [CONTRIBUTING.md](CONTRIBUTING.md#ai-assisted-development)).

## License

[Apache License 2.0](LICENSE).
