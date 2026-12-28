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

## Tests

Tier table; a changed digest drops the confirmation; hints never produce
a confirmed tier; a profile draft leaves unknown tools out.
