# Contributing

## Sign-off

Every commit carries a `Signed-off-by:` trailer that matches its author,
certifying the [Developer Certificate of Origin](DCO):

```sh
git commit -s
```

CI checks every commit of a pull request and of every push to main
(`scripts/check-dco.sh`). `make hooks` installs a commit-msg hook that runs
the same check before a commit is made. To sign off commits you have
already made:

```sh
git rebase --signoff origin/main
```

## AI-assisted development

Much of doorward is written with an AI coding assistant (Claude Code). The
assistance is disclosed, not hidden:

- Every commit is authored and signed off by the person who submits it,
  who answers for it under the DCO. An AI cannot certify the DCO, so a
  commit authored, committed or signed off by an AI identity is refused.
- Commits and pull requests carry no AI attribution: no `Co-Authored-By:`
  naming an assistant, no `Claude-Session:` trailer, no credit in the
  message. The person who signs off is the contributor. This section and
  the README are where the assistance is stated.
- The assistant drafts code and tests. The invariants in a specification
  are written and changed by a person.

## Development setup

Go 1.26 and, for `make lint`, golangci-lint v2.15 or later. The journal's
tests need PostgreSQL 16; without `DOORWARD_TEST_POSTGRES_DSN` they are
skipped locally and fail in CI.

```sh
docker run -d --name doorward-test-db -e POSTGRES_PASSWORD=postgres -p 55432:5432 postgres:16-alpine
export DOORWARD_TEST_POSTGRES_DSN='postgres://postgres:postgres@127.0.0.1:55432/postgres?sslmode=disable'
```

```sh
make hooks   # once per clone
make ci      # tidy, fmt, vet, lint, tests with the race detector
make fuzz    # every fuzz target, 30 s each (FUZZTIME=5m for longer)
make build   # bin/doorward
make demo    # with Docker: PostgreSQL, a demo tool server behind doorward, a few calls
```

Run `make ci` before you push. CI runs the same, plus the fuzz targets and
a check of the release configuration.

## How we write code

The aim of every rule here is that a change can be reviewed line by line
by one person.

### Clean architecture

The layers, what each may import, and how to add a component are in
[docs/architecture.md](docs/architecture.md). In short:

- the domain is pure: types and functions, no I/O, no clock, no globals;
- a use case declares the ports it needs as interfaces;
- an adapter implements ports for one technology and holds no rules;
- `cmd/doorward` is the only place that wires them together;
- third-party libraries stay in adapters and `cmd`.

`golangci-lint` refuses an import that breaks the layer rule.

### Comments

Write a comment only for what the code cannot say:

- an invariant the code relies on or protects;
- a security reason ("forward the bytes that were evaluated, not a
  re-encoding");
- a constraint that would surprise a reader, with its cause;
- a pointer to the specification section the code implements.

Do not write a comment that restates a name, narrates what the next lines
do, or records how the code came to be: the commit message is for that.
An exported identifier gets a doc comment when its name and signature do
not already say what a caller needs. When a comment seems necessary, try a
better name or a smaller function first.

### Documents

- No filler: no introductions, no summaries of what was just said.
- Tables and short bullets before paragraphs. A reader skims.
- A section stands on its own: no "see below", no pointer to another
  section or file for something that fits in a line.
- Say a thing once, in one place.

### Tests

- Negative cases first, table-driven: what must be refused, and with which
  reason.
- Fuzz targets (`go test -fuzz`) for parsers and the canonical encoder.
- Property tests for the journal: the chain verifies if and only if it is
  unmodified.
- Golden files for records and reports, one set per schema version.
- The race detector is always on.

### Dependencies

The standard library first. A new dependency is named and justified in the
pull request that adds it. Today there is one: `github.com/jackc/pgx/v5`,
the PostgreSQL driver, used by the journal adapter alone. Dependencies are updated by a person, in a
signed-off commit like any other: a bot's commits cannot pass the sign-off
check. The Dependencies workflow runs `govulncheck` every week and whenever
`go.mod` changes. Update with `go get MODULE@VERSION`, then `go mod tidy`
and `make ci`.

## The trusted core

Some packages carry the product's promise: the canonical encoder, the
journal and its verifier, the parser of the evaluated copy of a call,
attribution and token validation, rule evaluation, the enforcement switch,
credential sealing, approval binding, checkpoint signing. The
[roadmap](docs/ROADMAP.md#47-trusted-core-vs-disposable) keeps the list.

For these:

1. a specification in [`/spec`](spec/README.md) is written and reviewed **before** the code;
2. the pull request names the invariants it touches;
3. it adds negative tests, and fuzz or property tests where the spec asks;
4. a change to a record's shape or hashing is a new schema version, and
   the verifier keeps accepting every earlier one.

## Pull requests

- One [roadmap](docs/ROADMAP.md) step per pull request, and one concern.
- At most about 400 changed lines of Go outside tests. Split a larger
  change before review, not during it.
- Fill in the template: what changed, the invariants touched, the negative
  tests added, and how a reviewer validates it.
- A change that affects evidence (a record, a hash, a report) says so in
  the description.

## Repository layout

```
cmd/doorward/        composition root: names the build, wires adapters to use cases
cmd/demo-invoices/   a small MCP server for the quick start; not part of the product
internal/domain/     pure types and functions; today: canonical (the encoder hashes are taken over), record (journal lines and their chain), redact (the shape of arguments without their values), message (what is read from a request body), attribution (who a call came from, as claimed)
internal/app/        use cases and the ports they need; today: observe (record a call, then let it pass), journal (check a chain, read an export), inventory (who called what, counted), audit (what a person reads of the journal)
internal/adapter/    one package per technology; today: cli, journalpg, mcpproxy, webui (the audit pages)
spec/                invariants, glossary, fail modes, threat model, record schema, and a spec per trusted-core package
docs/                roadmap, architecture, releases
scripts/             check-dco.sh, fuzz.sh, hooks/, demo.sh and demo-calls.sh for the quick start
```
