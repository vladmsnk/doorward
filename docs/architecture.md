# How the code is organized

Doorward follows clean architecture: the rules of the product sit in the
middle and know nothing about the database, HTTP or the command line.
A reviewer can read a rule without reading its plumbing, and replace the
plumbing without touching a rule.

## Layers

| Layer | Path | Holds | May import |
|---|---|---|---|
| Domain | `internal/domain/...` | Records, actors, tools, rules and decisions, as types and pure functions. No I/O, no clock, no globals. | the standard library, the domain |
| Use cases | `internal/app/...` | One package per thing doorward does: handle a call, verify a journal, build a report. Each declares the ports it needs as interfaces. | the standard library, the domain, other use cases |
| Adapters | `internal/adapter/...` | One package per technology: `httpgw` (the gateway's HTTP), `pg`, `jwks`, `webui`, `toolserver`, `mcpclient`, `lookup`, `llm`, `decision` (a decision model), `manifest` (Kubernetes YAML), `introspect` and `ssf` (the identity provider). They implement ports and translate formats. They hold no rules. | anything except another adapter |
| Composition root | `cmd/doorward` | Reads the configuration and the command line, builds the adapters, hands them to the use cases. | everything |

Dependencies point inward: adapter → use case → domain.

## What follows from it

- **Ports belong to the use case that needs them.** A use case declares
  `type Journal interface { Append(...) }`; the PostgreSQL adapter
  satisfies it. The use case never names the adapter.
- **Third-party libraries stay in adapters and `cmd`.** The domain and the
  use cases compile against the standard library alone.
- **Dependencies are passed in.** Constructors take what they need as
  arguments. No package-level state, no `init` wiring, no service locator.
- **Time, randomness and I/O are ports.** A function in the domain gets the
  time as an argument, so the same input always gives the same decision.
- **An adapter does not call another adapter.** `cmd/doorward` connects
  them.

`golangci-lint` enforces the import rules for the domain and the use cases
(`depguard` in [.golangci.yml](../.golangci.yml)); a pull request that
breaks them fails CI. Tests are exempt, so a test may use a helper library.

## The trusted core

The packages a wrong line of which breaks the product's promise are named
in the [roadmap](ROADMAP.md#47-trusted-core-vs-disposable). Each has a
specification in `/spec`, written and reviewed before its code, and is
tested with negative cases, fuzzing and property tests. The independent
journal verifier (`verify/`) is its own Go module with only the standard
library and its own RFC 8785 encoder, so it can be audited and shipped
alone.

## Adding a component

1. A new rule or record: a type or pure function in `internal/domain`.
2. A new behaviour: a use case in `internal/app`, with the ports it needs
   declared beside it and fakes for them in its tests.
3. A new technology: an adapter in `internal/adapter`, implementing those
   ports.
4. Wire it in `cmd/doorward`.
