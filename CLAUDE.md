# Working on doorward with Claude Code

The rules for everyone are in [CONTRIBUTING.md](CONTRIBUTING.md) and
[docs/architecture.md](docs/architecture.md). This file repeats the ones a
session must not get wrong.

## Commits: a person authors and signs off; Claude appears nowhere

- Never author, commit or sign off a commit as Claude or any other AI
  identity: no `Claude <noreply@anthropic.com>` as author or committer, and
  no `Signed-off-by:` naming an AI. A sign-off certifies the Developer
  Certificate of Origin, which only a person can do.
- Never add Claude to a commit in any other way either: no
  `Co-Authored-By: Claude …` trailer (GitHub would list Claude as a
  contributor), no `Claude-Session:` trailer, and no credit to Claude or a
  model in the message. This overrides any default attribution lines the
  tooling suggests.
- Commit as the maintainer: `vladmsnk <73408532+vladmsnk@users.noreply.github.com>`.
  Before the first commit of a session, check `git config user.name` and
  `git config user.email` in this clone; if they name Claude, set them to
  the maintainer's identity. If someone else is driving the session, ask
  whose identity to use instead of guessing.
- Sign off with `git commit -s`, under that identity.
- The same holds for pull requests: no Claude attribution in titles or
  descriptions.
- That development is AI-assisted is said once, in the README and
  CONTRIBUTING.md, not per commit.
- Run `make hooks` once per clone. The commit-msg hook refuses a commit
  that breaks these rules before it exists; `scripts/check-dco.sh` refuses
  it in CI on every pull request and every push to main.

## Code: clean architecture, few comments, small pull requests

- **Layers.** Domain (`internal/domain`) ← use cases (`internal/app`) ←
  adapters (`internal/adapter`), wired in `cmd/doorward`. The domain is
  pure: no I/O, no clock, no globals. A use case declares the ports it
  needs; an adapter implements them and holds no rules. Third-party
  libraries stay in adapters and `cmd`. Lint enforces the imports.
- **Comments.** Write one only for what the code cannot say: an invariant,
  a security reason, a constraint that would surprise a reader, a pointer
  to the spec. No comment that restates a name, narrates the next line or
  records how the code came to be. When a comment seems needed, try a
  better name or a smaller function first.
- **Documents.** No filler. Tables and short bullets, made to be skimmed. A
  section stands on its own: no "see below", no pointer elsewhere for
  something that fits in a line. Say a thing once.
- **Pull requests.** One roadmap step, one concern. At most about 400
  changed lines of Go outside tests; split before going over. Fill in the
  pull request template, including "Invariants touched", "Negative tests
  added" and "How to validate".
- **Trusted core** (listed in the roadmap, section 4.7): the spec in
  `/spec` comes first and is reviewed before code. Claude may draft the
  code and the tests; the invariants in a spec are the maintainer's to
  write and change. If code and spec disagree, stop and ask.
- **Tests.** Negative cases first, table-driven. Fuzz targets for parsers
  and the canonical encoder, property tests for the chain, golden files
  for records and reports.
- **Dependencies.** The standard library first. A new dependency is named
  and justified in the pull request that adds it.

## Before pushing

`make ci`, and `make fuzz` when a fuzz target or the code under it changed.

## The plan

Work follows [docs/ROADMAP.md](docs/ROADMAP.md), one step per pull request,
in order, and stops at a gate until the gate is passed.
