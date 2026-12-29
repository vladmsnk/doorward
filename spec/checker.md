# A model looks at allowed calls

Off until configured (`checker`). Packages `internal/app/gateway`
(asking), `internal/domain/policy` (what a verdict can do) and
`internal/adapter/llm` (the question).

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

## What a verdict does

| Verdict | Decision | Reason |
|---|---|---|
| `pass` | `allow`, as the rules said | `allowed` |
| `deny` | `deny` | `denied_by_model` |
| `ask` | `deny`, until a person signs an approval | `needs_person` |
| No answer in `checker.timeout`, or any other answer | `deny`; with `on_failure: "pass"`, `allow` | `model_unavailable`; `allowed` |

There is no answer that opens a call. The record says what the model
said, which model it was and how long it took.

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
- It adds the model's answer time to every call it looks at.

## Tests

Every verdict and every kind of failure; a refused call is never put to
the model; an approval holds for its exact arguments, person and time;
the header does not reach the tool server.
