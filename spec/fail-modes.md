# Fail modes

Observe mode fails open and records it. Enforce mode fails closed. Each row
is a negative test, added by the step in the last column.

## On a call

| # | Situation | Observe | Enforce | Step |
|---|---|---|---|---|
| F-1 | Decision record cannot be committed (journal down or too slow) | Forward. Count it. Write a gap record when the journal is back. Health: degraded. | Do not forward. Tool error: "the call was not made". | A10, B3 |
| F-2 | Outcome record cannot be committed | Answer already sent. Outcome stays unknown. Counted in the next gap record. | Same. | A6, A10 |
| F-3 | Message unreadable: not JSON, bad UTF-8, duplicate member, not JSON-RPC 2.0, a batch, too large | Forward untouched. Record as `unparsed` with the reason and the body hash (no hash for a body over the size limit). | Refuse with a JSON-RPC error. Record it. | A5, B2 |
| F-4 | Arguments have a number the canonical form cannot hold exactly | Forward. Record the tool, without an argument hash. | Refuse. Record it. | A5, B2 |
| F-5 | Rules cannot be evaluated for this call | Forward. Record `would_decision.effect = error`. | Deny. Record it. | A14, B2 |
| F-6 | Actor cannot be established (no token, unreadable token) | Forward. Record the actor as unknown. | Refuse with 401 where a verified token is required. Record it. | A7, B1 |
| F-7 | Upstream unreachable | Answer 502. Outcome: `not_sent`. | Same. | A6 |
| F-8 | Upstream times out or the stream breaks | Outcome: `unknown`. No retry. | Same. | A6 |
| F-9 | Agent disconnects before the answer is complete | Outcome: `unknown`. | Same. | A6 |
| F-10 | Doorward crashes between decision and outcome | Decision without outcome: unknown. | Same. | A6 |
| F-11 | Doorward is down | The call fails. No bypass. | Same. | A11, E6 |

## At start

| # | Situation | Observe | Enforce | Step |
|---|---|---|---|---|
| F-12 | The journal's last record does not verify | Do not start. | Same. | A3a |
| F-13 | The rule set does not load | Start. Record `would_decision.effect = not_evaluated`. | Do not start. | A14, B2 |
| F-14 | No upstream configured, or an invalid one | Do not start. | Same. | A5 |

## Never, on any failure path

- Drop a forwarded call from the gap count.
- Log a credential or an argument value while reporting the failure.
- Forward a call an enforced rule refused.

## Open questions

| # | Question | Proposed |
|---|---|---|
| 1 | F-1: how long does observe mode wait for the journal before forwarding? | 250 ms, configurable. Decide in A10 from measurements. |
| 2 | F-10: after a restart, write an `unknown` outcome for each attempt left without one? | Yes. Decide in A6. |
| 3 | F-13: should a broken rule set stop an observe-only deployment? | No. The records say the rules were not evaluated. |
