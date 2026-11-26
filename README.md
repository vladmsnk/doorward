# Doorward

[![CI](https://github.com/vladmsnk/doorward/actions/workflows/ci.yml/badge.svg)](https://github.com/vladmsnk/doorward/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Doorward is a self-hosted gateway between AI agents and a company's tool
servers.** People grant access with signed rules. The gateway decides
every call before it reaches the server and records it in a hash-chained
journal. A guardian reads the journal and proposes temporary narrowing
patches that a deterministic checker validates and a person signs.

Apache-2.0 · Go · **Status: rebuilding from an empty tree** on the plan in
[docs/ROADMAP.md](docs/ROADMAP.md). The earlier implementation is in the
history up to commit `43cdff3`.

## Documentation

- [Roadmap](docs/ROADMAP.md): the steps and their milestones
- [Specifications](spec/README.md): invariants, threat model, formats
- [How the code is organized](docs/architecture.md)
- [Releases](docs/releases.md)
- [Contributing](CONTRIBUTING.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Every commit is signed off under the
[Developer Certificate of Origin](DCO).

Development is AI-assisted: much of the code is written with Claude Code.
Every commit is authored and signed off by a human maintainer, who answers
for it (see [CONTRIBUTING.md](CONTRIBUTING.md#ai-assisted-development)).

## License

[Apache License 2.0](LICENSE).
