# What an answer may hold

Off for an operation until its confirmation describes its answers
(`answers`). Packages `internal/domain/catalog` (reading an answer),
`internal/app/gateway` (deciding) and `internal/adapter/httpgw` (holding
it back).

A rule on a request cannot see what comes back. "What blocks issue 1?" is
about an issue the agent may read, and the answer can hold an issue of a
repository it may not. So the answer is held to the same rules:

**An answer gives an agent only things it could have asked for itself.**

## Describing an answer

`answers` in a confirmation or a profile lists the things its answers
hold:

```json
"answers": [
  {"variants": ["get_blocked_by", "get_blocking"], "each": "[]",
   "object": ["repository"], "as": "issue_read:get"}
]
```

| Member | Meaning |
|---|---|
| `variants` | Optional: only for these variants of the operation |
| `each` | Where the things are: `items[]`, `groups[].items[]`, `[]` for an answer that is a list, nothing for an answer that is one thing |
| `object` | The object of each thing, in parts read from it, as `object_args` (catalog.md). A value may hold several parts (`shop/web`). No lookups and no lists |
| `as` | The operation that reads such a thing by itself. Unset: the operation that was called |

## Deciding

1. Every thing is put to the rules as a call of `as` on its object, by the
   same agent for the same person, under the rule set in force when the
   answer arrives.
2. If all are allowed, the agent gets the server's bytes, unchanged.
3. If one is not, or the answer cannot be read, the agent gets nothing of
   it: the whole answer is withheld.

| The answer | Is |
|---|---|
| An error (JSON-RPC, HTTP, or `isError`) | Passed on |
| No content, `null` or an empty list where `each` looks | Passed on |
| Not JSON; a content block that is no text; a member of the result nobody described; a list or part that is missing | Withheld, `answer_not_read` |
| More than 4 MiB, or more than 1000 different things | Withheld, `answer_too_large` |
| A thing the rules do not allow | Withheld, `answer_not_allowed` |

A result may carry the same thing twice, as text and as
`structuredContent`: each copy is read.

| Mode | |
|---|---|
| Enforce | As above |
| Observe | Passed on as it arrives; the record says what enforce mode would have done |

## On the wire

- The request was carried out: withholding an answer undoes nothing. The
  agent is told so: `doorward: answer withheld (<reason>), the call was
  carried out, attempt <attempt>`, as a tool result with `isError`.
- In an event stream only the answer waits. Notifications and requests of
  the server pass as they come, or a server that asks the agent something
  would wait for ever.
- A `GET` with `Last-Event-ID` on a server that has any `answers` in force
  is refused in enforce mode (`answer_unchecked`): the rest of an answer
  would arrive where nobody knows what it answers.
- The request asks for no compression; a compressed answer is withheld.

## Record

The `outcome` gets `answer` (record.md, schema 3): what was done and why,
how many things were read, and the first that was not allowed.

## Limits

- Only what the description names is seen. A text that quotes a foreign
  document passes.
- Notifications, error texts and answers to anything but `tools/call` are
  not read.
- An agent learns that something was withheld, and so that it exists.
- A whole answer is withheld for one thing in it: narrow the question, or
  grant the thing.

## Tests

Negative first: a foreign thing in the text, in `structuredContent`, in a
later event, in one of several blocks; every unreadable form; a denied
thing inside an allowed place; the bytes of an allowed answer unchanged;
a server's own request passed before the answer; a fuzz target for the
reader and one for the event splitter.
