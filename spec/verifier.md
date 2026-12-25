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
| Schema | A record's `schema` is not the one of its kind: `2` for `stop` and `signal`, else `1` |
| Stops (proposed) | The `attempt` is not of an earlier decision that was forwarded, and `allow` when the cause is a patch, unless an earlier `gap` admits to a missing record; the attempt was already `stopped`, or already `would_stop`, or `would_stop` more than 1 s after it was `stopped`; a value is outside its list; `would_stop` without `left_open`, or `stopped` with it; `ms` is not the time from `withdrawn` to `at`; `never_opened` with an answer or a cancel; messages with `answer` `none`; `messages` or `ms` is not a whole number; the cause is a patch and `reason` is not `not_allowed`, `identity_not_verified` or `denied_by_rule`, or `rule` is not one of an earlier patch in the last case and empty in the others; `stopped` for an attempt that has an `outcome` other than `unknown`, before or after |
| Causes (proposed) | A `patch` cause whose `source` is not the digest of an earlier patch, or whose `rules` and `withdrawn` are not that patch's version and `ts`; an `event` cause whose `source` is not the `jti` of an earlier `signal`, whose `withdrawn` is more than 60 s after that signal's `ts` (another instance may accept an event again; earlier is honest, as the record can be late), or whose attempt was for a person other than the `subject` of a signal without a `session`; a `token` cause with a `source`; a `reason` that does not fit the cause |
| Signals (proposed) | A `jti` accepted twice; neither session nor person named; a person without `before` |

Every failure names the line. Exit status 0 when all pass, 1 otherwise.

It does not re-run the checker or the decision: it proves that the
journal is unchanged and that every decision names a rule set that was
really in force, not that each decision was right.

## Tests

The same golden journals as `doorward verify`; each failure row produced
by editing a copy. A journal written before schema 2 gives the same
result as before.
