# Fail modes

What doorward does when something fails. Observe mode fails open and says
so in the journal. Enforce mode fails closed. No row may be implemented
differently without changing this table first.

Each row is a negative test: the step that builds the behaviour adds it.

## The call path

| # | Situation | Observe mode | Enforce mode | Invariant | Step |
|---|---|---|---|---|---|
| F-1 | The decision record cannot be committed (journal down, or the commit deadline passes) | Forward. Count the call. Write a gap record when the journal accepts records again. Health reports degraded; one alert line is logged. | Do not forward. Answer with a tool error that says the call was not made. | I-3, I-4, I-5 | A10, B3 |
| F-2 | The outcome record cannot be committed | The answer has already gone to the agent. The attempt has a decision and no outcome: outcome unknown. Counted in the next gap record. | Same. | I-6 | A6, A10 |
| F-3 | The message cannot be read unambiguously: not JSON, invalid UTF-8, a duplicate member name, not a JSON-RPC 2.0 request, a batch, or over the size limit | Forward the bytes untouched. Record the attempt as `unparsed` with the reason and the hash of the body. | Refuse with a JSON-RPC error. Record the refusal. | I-8, I-9 | A5, B2 |
| F-4 | The message is readable but its arguments have no exact canonical form | Forward. Record the tool, no argument hash, no `logical_op_id`. | Refuse. Record the refusal. | P-1 | A5, B2 |
| F-5 | The rule set cannot be evaluated for this call | Forward. Record `would_decision.effect = error`. | Deny. Record the denial with its reason. | I-2 | A14, B2 |
| F-6 | The actor cannot be established (no token, a token that does not parse) | Forward. Record the actor as unknown, grade `asserted`. | Refuse with 401 where a verified token is required. Record the refusal. | I-1 | A7, B1 |
| F-7 | The upstream cannot be reached | Answer 502. Outcome record: `forwarded: false`, status `not_sent`. | Same. | I-6 | A6 |
| F-8 | The upstream does not answer in time, or the stream breaks | Outcome record: status `unknown`. Never retry on the agent's behalf. | Same. A write or critical call is never retried automatically. | I-6 | A6 |
| F-9 | The agent disconnects before the answer is complete | Outcome record: status `unknown`. The upstream may have acted. | Same. | I-6 | A6 |
| F-10 | Doorward crashes between the decision record and the outcome record | The attempt has a decision and no outcome: outcome unknown. | Same. | I-6 | A6 |
| F-11 | Doorward is down | The agent's call fails. There is no bypass path. This is why a Mode A pilot runs outside production first. | Same. Availability is documented with E6. | — | A11, E6 |

## Start-up and configuration

| # | Situation | Observe mode | Enforce mode | Invariant | Step |
|---|---|---|---|---|---|
| F-12 | The journal's head does not verify at start (the last record's hash or link is wrong) | Do not start. A journal that does not verify is not appended to. | Same. | I-7 | A3 |
| F-13 | The rule set does not load or does not validate | Start. Record every call with `would_decision.effect = not_evaluated`. | Do not start. | I-2 | A14, B2 |
| F-14 | The configuration names no upstream, or one that is not a valid URL | Do not start. | Same. | P-2 | A5 |

## What a fail-open path must never do

- Drop a call from the count that goes into the gap record.
- Write a credential, or an argument value that redaction would have
  removed, into a log line while explaining the failure.
- Turn an enforced refusal into a forward. Fail-open belongs to observe
  mode alone.

## Open questions

1. **The commit deadline in F-1.** How long observe mode waits for the
   journal before it forwards without a record. Proposed: 250 ms,
   configurable, decided with A10 from measurements.
2. **F-10 after a restart.** Whether doorward appends an outcome record
   with status `unknown` for each attempt left without one, or leaves the
   absence to speak. Proposed: append them, so a reader of the journal
   needs no join to see what is unknown. Decided with A6.
3. **F-13 in observe mode.** Whether a broken rule set should stop an
   observe-only deployment. Proposed: no, since nothing depends on the
   rules there, and the records say they were not evaluated.
