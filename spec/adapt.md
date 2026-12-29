# Drafting for a new server

`doorward adapt`. Packages `internal/app/adapt` (the agent),
`internal/domain/catalog` (`Compare`, the check).

A new tool server means a tier, an object and a rule for each of its
tools. A model drafts them from two things: the server's own tool list
and the access policy in plain words. A program checks the draft, and a
person signs it or does not (R-3, R-6).

## Steps

| Step | The model | The program |
|---|---|---|
| 1 Survey | Chooses one way to name the server's objects and the lookups that needs | Checks each lookup against the schemas and asks the server for a thing that does not exist |
| 2 Describe | Gives each tool a tier and a reading (catalog.md) | Every argument must exist, every value of a verb must have a tier, no tool may be left out; names nobody reads and tiers below the server's own hints go back once as doubts |
| 3 Cases | A separate question that sees the policy but no rules writes example calls and what the policy says of each | Drops calls to tools that do not exist |
| 4 Read again | Looks again at each description that refuses, unread, a call the policy grants | Takes the new one only if it has no errors and reads more of those calls. No operation of a reviewed profile is changed |
| 5 Rules | Writes the rules, each agent's by itself | Refuses an allow for every agent, every operation or a tool with variants, and patterns no object can match. Decides the cases with the gateway's own code and gives the model those that disagree |

An operation that takes both a container and a thing from the call would
believe the caller. Where another operation looks the container of such a
thing up, the program adds that lookup itself: it only narrows. Beside
its main object, a further object counts only when the call names its
thing: the program takes a bare `?` off that part.

Up to 3 corrections for each list of tools; a tool still described wrongly
then stays undescribed, and with that closed. 6 rounds for the rules.
What still disagrees then is shown to the person, not settled.

## Looking around

With `--look` the model may call tools, but only those the server itself
marks read-only, through the program and with doorward's credential. The
answers, shortened, go to the model's provider. A server that marks a
dangerous tool read-only can have it called: use `--look` on a server you
trust that far, or on a copy of it.

## Result

| File | |
|---|---|
| `profile.json` | The profile |
| `catalog.json` | Unsigned `settings` patch with the confirmations |
| `rules.json` | Unsigned `widen` patch, and what must stay closed as `deny.json` |
| `review.md` | What the person should look at first: cases that disagree, critical operations opened, questions the policy leaves open, doubts |

## After the first time

- `--profile` keeps the operations of a reviewed profile as they are and
  describes only the tools it does not name.
- Recorded refusals are given to step 5, so that a grant the policy means
  and the rules lack is found. It is a draft again.

## Limits

- Tool descriptions are the server's words. A server that lies in them
  can mislead the draft; the check does not see it.
- Cases and rules come from the same model. What it misreads in the
  policy both times, the cases do not find.

## Tests

Each kind of wrong description is refused with words that say what is
wrong; a second reading that is worse than the first is dropped; a tool not marked read-only is never called; an answer with
members nobody asked for, or that stays wrong, gives no draft; a
disagreement is left to the person.
