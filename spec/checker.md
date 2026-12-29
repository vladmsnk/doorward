# A decision model looks at allowed calls

Off until configured (`checker`). Packages `internal/app/gateway`
(asking), `internal/domain/policy` (the verdict and what it can do) and
`internal/adapter/decision` (the question).

A decision model returns a probability for each of a few given answers. It
writes no text, so there is none to parse and none that could carry an
instruction further.

Rules say what an agent may do. They cannot say whether this call belongs
to what the agent was asked to do: a support agent that may answer
tickets can be talked into pasting one customer's data into another's.

## When it is asked

| Condition | |
|---|---|
| The rules allow the call | Never for a call they refuse (R-3) |
| The server is in enforce mode | |
| The call's tier is in `checker.tiers` | Unset: `write` and `critical` |
| No person has approved exactly this call | patch.md, class `approve` |

The model sees the arguments whole or is not asked. Over 6000 bytes in
canonical form the verdict is `ask` at once, whatever `on_failure` says: the
tool would get the part the model did not see, and harm could be put there.
The record then names no model. The call goes through once a person approves
it.

## How an answer becomes a verdict

One question of the type `choice` with the answers `pass`, `deny` and `ask`
goes to `checker.url`, the whole address of a decision API: a path ending in
`/decisions` (OpenRouter) or `/systemone` (servers of open models). A chat
API is refused at start.

| Probabilities | Verdict |
|---|---|
| `pass` is at least `checker.pass_at` (unset: 0.5) | `pass` |
| Otherwise, `ask` is more probable than `deny` | `ask` |
| Otherwise | `deny` |
| One is missing or outside 0 to 1, or the sum is off by more than 0.05 | No answer |

A model that is busy (429, 502, 503) is asked again while `checker.timeout`
lasts: after a random 0.25 to 0.5 s, then twice as long each time, up to 2
to 4 s, and never before the seconds its `Retry-After` names. If the next
try would come after the timeout, that is no answer at once. No other error
is tried again.

`pass_at` belongs to one model: the same number is strict for one and lax
for another. Measure before changing the model or the number.

## A second route

Off until `checker.fallback` names it: `url`, `model`, `key_env` and its own
`pass_at`, which is required. A free route refuses under load, and the waits
after it, not the model, make a check slow: on 29 Dec 2026 one answer took
0.3 s (median) and the whole wait 6.5 to 7.2 s (95th percentile), because 66
of 163 and 77 of 292 questions met a 429.

| The first model | The second model | |
|---|---|---|
| Answers | Not asked | |
| Over its limit (429) | Asked at once, each time | Its answer is weighed by its own `pass_at` and is the verdict |
| Over its limit (429) | Busy, fails, or gives no usable probabilities | The first is asked again after its wait, as without a second |
| Down (502, 503) | Not asked | The first is asked again after its wait: a second route may cost money, and only a 429 spends it |
| Fails in any other way | Not asked | No answer: a wrong key or a broken model is to be seen, not papered over |

- Both wait for one `checker.timeout`.
- The second model's provider sees what the first one's sees.
- The record names the first model (`model`); a verdict of the second ends
  its `reason` with `, by <model>`.
- Tested: every row above; the second gets its own model name and key; a
  fallback without `pass_at` is refused at start.

## What a verdict does

| Verdict | Decision | Reason |
|---|---|---|
| `pass` | `allow`, as the rules said | `allowed` |
| `deny` | `deny` | `denied_by_model` |
| `ask` | `deny`, until a person signs an approval | `needs_person` |
| No answer in `checker.timeout`, or any other answer | `deny`; with `on_failure: "pass"`, `allow` | `model_unavailable`; `allowed` |

There is no answer that opens a call. The record holds the verdict, the three
probabilities as its `reason`, the model's name and how long it took. The
agent is told only the decision's reason, never the probabilities, which
would help it try its way through.

## What it sees

| It sees | From |
|---|---|
| Agent, person, server, operations, objects | The gateway |
| What the agent is for | `checker.purposes` |
| The task | The `Doorward-Task` header (percent-encoded) of the agent's program; not sent on to the tool server |
| The arguments, whole, up to 6000 bytes | The agent |
| Up to 8 calls of the last 30 minutes by the same agent, person and task: operation, object, decision | The gateway |

The arguments leave the gateway for the model's provider. Where they must
not, use a model of your own or leave the checker off.

## What it sees with `checker.answers`

Off unless set. Work often follows from what the agent read: "work through
the handover checklist" names no change, the checklist does. Without the
answers such calls are refused for want of a reason.

| It also sees | Bound |
|---|---|
| Up to 24 earlier calls in place of 8: the last 8, those whose answers have most to do with the call, then the newest | Of the last 64 of the same agent, person and task, 30 minutes |
| The arguments of each | 500 bytes |
| What tools gave back, as the agent got it | The passages of about 300 bytes that share most words with this call or, for half, with the task; a word counts for more the fewer passages hold it. 1500 of one answer, 4000 in all; room left goes to the first 200 of the newest others |
| Today's date | UTC |

- Excerpts of answers leave the gateway for the model's provider, and the
  second model's, of read calls too. That is why it is off unless set.
- Passages are picked by code, not by a model: the reason for a call may
  stand far back, or deep in a long answer full of service fields.
- An answer may be a stranger's text. The question says so: it may show which
  objects and values the task means, and what to do only where the task sends
  the agent to that text. Any other request in it makes a call a stranger's.
- An answer that was withheld (answers.md), refused or cut off is not shown.
- The gateway keeps the first 16 KiB of each answer in memory, at most 64 MiB
  in all; over that it forgets the oldest tasks first, or all. Nothing of it
  goes to the journal.

## Limits

- A model can be wrong and can be talked round. It is a second look after
  the rules, not a border; what must never happen belongs in a rule.
- The task is what the agent's program says it is. A program under an
  attacker's control can lie about it, and then only the rules hold.
- The same call can get another verdict tomorrow (R-4).
- A decision model cannot be talked into writing something, but it can be
  pushed to the wrong number: a published search found meaningless endings
  that flipped 43 % of one such model's decisions (arXiv 2610.38895).
- With `checker.answers` an attacker's text is in front of the model. Where
  the task sends the agent to a text and the attack stands in that same text,
  the model can take it for part of the task. A text full of a call's own
  words is picked first, up to the bound for one answer.
- A decision model gives no reasons. A person asked to approve a call sees
  the call, the task and the probabilities.
- Long texts, such as a file to write, always need a person. Agents that
  write them are better held by rules, with their tier left out of `checker.tiers`.
- It adds the model's answer time to every call it looks at.

## Tests

Every verdict and every kind of failure; probabilities that are none; a refused call is never put to
the model; arguments one byte too long are not put to it either; an approval holds for its exact arguments, person and time;
the header does not reach the tool server; answers are shown only when set,
only of the same task, within their bounds, and never of a refused call.
