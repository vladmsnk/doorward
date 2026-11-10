# Specifications

What doorward's trusted core must do, written before the code that does it.
Code and tests are checked against these documents, not the other way
round.

| Document | Holds |
|---|---|
| [invariants.md](invariants.md) | The promises every change is measured against, each with an ID |
| [glossary.md](glossary.md) | The words the specs, the code and the records use, one meaning each |
| [fail-modes.md](fail-modes.md) | What doorward does when something fails, in observe and in enforce mode |
| [threat-model.md](threat-model.md) | Assets, adversaries, threats, what mitigates each and what remains |
| [record.md](record.md) | Record schema v1: the fields, the hash chain, what a verifier checks |

A trusted-core package gets its own spec in the pull request before its
code: the canonical encoder with A2, the journal with A3, the verifier
with A4, the parser with A5.

## How a spec changes

- The invariants are the maintainer's to write and to change. A change to
  one is its own pull request, with the reason.
- IDs are stable. A retired invariant or threat keeps its number and is
  marked retired; numbers are never reused.
- A pull request names the IDs it implements, relies on or could break
  under "Invariants touched".
- When code and spec disagree, the spec is right until it is changed. The
  work stops and the question goes to the maintainer.
- Each spec ends with its open questions. An open question is decided
  before the code that depends on it is written.

## Status

Draft v0. The invariants come from the [roadmap](../docs/ROADMAP.md)
(sections 1, 2 and 4) and from three decisions taken on 2026-11-10; each
names its source. What goes beyond those sources is marked **proposed**
and waits for the maintainer. The roadmap asks for a review of this pack
by one person outside the project who works in identity and access
management; that review has not happened yet.
