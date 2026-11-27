# Independent verifier

`doorward-verify`, its own Go module under `verify/`, with no code shared
with doorward and no dependencies beyond the standard library (I-7). It
reads an exported journal (one record per line) and checks:

| Check | Fails when |
|---|---|
| Canonical | A line is not its own canonical form (RFC 8785) |
| Hash | `hash` is not the SHA-256 of the line without `hash` |
| Chain | `seq` is not the previous plus one, or `prev` is not the previous `hash` |
| Signatures | A `patch` record's JWS does not verify with its `kid`, or `digest` is not the SHA-256 of its payload. With `--keys doorward.json` the keys are the configured ones and trust records grant nothing; without it, the latest `trust` record before the patch, which only shows the journal is consistent with itself |
| Keys | With `--keys`, or a trust record without it: the key may not sign the patch's class (a guardian key never `widen`, `revoke`, `settings`), the patch is after the key's `retired_after`, or a guardian patch has no `expires` within `max_ttl` plus 1 min of its `ts`, or evidence that is not an earlier attributable decision naming every agent of its rules |
| Members | A record has a member outside its kind's list, or lacks a required one. Members are read by exact name, never case-insensitively |
| Rule set versions | A `patch` record's `rules_before` is not the version before it, or `rules_after` not the recomputed one |
| Decisions | A `decision` names a rule set version that the patches before it never produced |

Every failure names the line. Exit status 0 when all pass, 1 otherwise.

It does not re-run the checker or the decision: it proves that the
journal is unchanged and that every decision names a rule set that was
really in force, not that each decision was right.

## Tests

The same golden journals as `doorward verify`; each failure row produced
by editing a copy.
