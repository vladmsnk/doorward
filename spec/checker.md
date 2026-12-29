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
| The arguments | The agent |
| Up to 8 calls of the last 30 minutes by the same agent, person and task: operation, object, decision | The gateway |

The arguments leave the gateway for the model's provider. Where they must
not, use a model of your own or leave the checker off.

## Limits

- A model can be wrong and can be talked round. It is a second look after
  the rules, not a border; what must never happen belongs in a rule.
- The task is what the agent's program says it is. A program under an
  attacker's control can lie about it, and then only the rules hold.
- The same call can get another verdict tomorrow (R-4).
- A decision model cannot be talked into writing something, but it can be
  pushed to the wrong number: a published search found meaningless endings
  that flipped 43 % of one such model's decisions (arXiv 2610.38895).
- A decision model gives no reasons. A person asked to approve a call sees
  the call, the task and the probabilities.
- It adds the model's answer time to every call it looks at.

## Tests

Every verdict and every kind of failure; probabilities that are none; a refused call is never put to
the model; an approval holds for its exact arguments, person and time;
the header does not reach the tool server.
