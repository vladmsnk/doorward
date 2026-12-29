# Catalog

What each server offers, and what a human confirmed about it. Package
`internal/domain/catalog`.

## Observed

From each `tools/list` answer that passes through the gateway (plain JSON
or an SSE stream). For each tool:

| Field | From |
|---|---|
| `name` | `name` |
| `digest` | SHA-256 of the canonical form of the whole tool object (name, description, input schema, annotations) |
| `read_only` | `annotations.readOnlyHint` is `true` |
| `destructive` | `annotations.destructiveHint` is `true` |

When no such answer was seen yet, `doorward catalog draft` asks the server
for its tools with doorward's credential and records the answer the same
way.

The hints are untrusted: MCP says so, and they only suggest a tier. A
changed set is written as a `catalog` record.

## Confirmed

A `settings` patch signed by a human (patch.md) confirms an operation:

| Field | Meaning |
|---|---|
| `server`, `op` | Which operation |
| `digest` | The observed digest being confirmed |
| `tier` | `read`, `write` or `critical` |
| `object_arg` | Optional: the top-level argument whose string value is the operation's object |
| the members under "Reading a call" | Optional: how to read calls whose object or operation is not one argument |

## Reading a call

| Member | Meaning |
|---|---|
| `object_args` | The parts of the object, joined with `/`: `["owner", "repo"]` gives `shop/web` |
| `op_arg`, `variants` | The argument that chooses what the call does, and the tier of each value. The operation is then `tool:value` |
| `op_default` | The variant of a call without `op_arg` |
| `op_present` | Instead of `op_arg`: the variant is the one of these arguments that is there |
| `variant_objects` | `object_args` of single variants |
| `also_objects` | Further objects of a call that names them, each a list of parts. All must be allowed |
| `lookups` | How to ask the server itself where an object is |
| `refuse` | Arguments no call may carry |
| `answers` | The things its answers hold ([answers.md](answers.md)) |
| `text` | `{arg, as}`: an argument that holds `sql` or `kubernetes` manifests; every table or resource in it is an object |

| Part | Meaning |
|---|---|
| `a.b` | The value at that path; the call is refused without it |
| `a?` | May be missing: the part is then `-` |
| `a?word` | May be missing: the part is then `word` |
| `=word` | Always `word` |
| `@name:a` | The answer of the lookup `name` for the value at `a` |
| `list[].a` | Each element of a list, one object for each; in `also_objects` only |

A call is refused, never guessed at, when a part is missing or no text or
whole number; when a member is there twice by letter case; when a part is
empty, `.`, `..`, `-`, `*`, has space around it or holds `/ \ ? # %` or a
control character (the last part may be a path of its own); when it names
a variant without a tier; when it has more than 64 objects.

### Lookups

```json
"lookups": {"folder": {"tool": "get_page", "arg": "id", "with": {}, "take": "meta.folder", "absent": "not found"}}
```

Before it decides, doorward calls `tool` on the same server with its own
credential and takes the value at `take` from the JSON answer.

| Case | Then |
|---|---|
| `tool` is not confirmed as `read` now | The call is refused |
| The caller's token did not verify | Nothing is asked |
| No answer in 5 s, an error, no value at `take` | The call is refused |
| The error contains `absent`, and the value itself does not | There is no such thing: an `also_objects` entry is left out, any other object refuses the call |
| More than 16 lookups for one call | The call is refused |
| The object's container is an optional part the call left out (`-`), and an `also_objects` entry looks it up for the same thing | The object with `-` is dropped: the server said what the call did not |

Nothing is kept between calls. The object can still move between the
answer and the call: a lookup narrows that gap to one round trip, it does
not close it. In observe mode doorward asks too, so the record says what
enforce mode would do.

### Texts

| `as` | Read as | Refused |
|---|---|---|
| `sql` | Variant = the statement's verb, object = `schema/table`, one for every table read or written | What the reader does not know for certain: functions outside a list, several statements that hide one another, dynamic SQL |
| `kubernetes` | Object = `namespace/kind/name` for every document | YAML anchors, tags, duplicate keys, lists of unknown form |

## Tier of a call

| Situation | Tier |
|---|---|
| Protocol method (message.md) | `protocol` |
| Confirmed, and the confirmed digest equals the latest observed digest | the confirmed tier |
| Not observed, not confirmed, or the digests differ | `unconfirmed`, treated as critical (R-10) |

So a server that changes a tool's description or schema loses that
tool's confirmation until a human confirms again.

## Suggested tier

Only for drafts a human reviews: `destructive` → `critical`; `read_only`
→ `read`; otherwise `write`. A profile overrides the suggestion.

## Profiles

A profile is a reviewed JSON file for one kind of service, under
`profiles/`:

```json
{
  "profile": "ci",
  "source": "where the operation list came from",
  "operations": [
    {"op": "getJobs", "tier": "read", "permission": "Job/Read"},
    {"op": "triggerBuild", "tier": "write", "object_arg": "jobFullName", "permission": "Job/Build"}
  ]
}
```

`doorward catalog draft` turns the latest observed catalog and a profile
into a `settings` patch for a human to review and sign. Operations the
server offers but the profile does not name stay unconfirmed, and the
draft lists them. Without a profile the draft confirms every operation at
its suggested tier, and says so.

A profile may hold **roles**: ready sets of grants whose objects are
templates, `{object}` for the object a person grants and `{parent}` for
what holds it. `doorward grant draft --profile P --role R --object X`
fills them in. A role names variants, never a tool that has them.

## Tests

One negative test for each reason to refuse a reading; fuzzing of both
text readers; the profiles against the tools' real schemas; a lookup that
fails, lies about its danger or repeats the value it was given. Tier table; a changed digest drops the confirmation; hints never produce
a confirmed tier; a profile draft leaves unknown tools out.
