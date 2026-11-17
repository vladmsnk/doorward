# Glossary

## Who acts

| Term | Meaning |
|---|---|
| Agent | The software making the call. |
| Principal | The party acting under the presented credential: the token's actor when it carries delegation, otherwise its subject. A person or a service account. |
| On-behalf-of | The party the principal acts for: the token's subject, when the token carries delegation. |
| Device | The machine the call came from, when known. |
| Actor | Agent, principal, on-behalf-of and device, with their identity grade. |
| Identity grade | How the actor was proven, weakest first: `asserted` (unverified claims), `idp-verified` (token checked against the firm's identity provider), `idp-verified+mfa` (that token shows multi-factor), `device-bound` (proof of an enrolled sidecar key), `device-bound-hw` (that key is in hardware). |

## What is called

| Term | Meaning |
|---|---|
| Upstream, server | One MCP server behind doorward, named in its configuration. |
| Tool | One operation an upstream offers. |
| Operation tier | `read`, `write` or `critical`. `unreviewed` until a person confirms it. |
| Call | One request from an agent to a tool. |
| Attempt | One arrival of a call at doorward. A retry is a new attempt. |
| Logical operation | Upstream + tool + arguments. Retries of a call share it. |

## What is decided

| Term | Meaning |
|---|---|
| Rule | Which actors, which tools, which effect, enforced or not. |
| Rule set version | Identifies one exact set of rules. |
| Shadow rule | Evaluated and recorded. Stops nothing. |
| Enforced rule | Can refuse a call. |
| Would-decision | What the rules say about a call. |
| Enforced decision | What doorward did: `allow`, `deny` or `approval_required`. |
| Observe mode | Nothing is enforced; every call is forwarded. Mode A. |
| Enforce mode | At least one rule is enforced. Modes B and C. |

## What is recorded

| Term | Meaning |
|---|---|
| Record | One line of the journal. |
| Decision record | An attempt and what was decided. Written before forwarding. |
| Outcome record | What happened to a forwarded attempt. Written after. |
| Forwarded | Handed to the upstream connection. Says nothing about what the upstream did. |
| Journal | All records, ordered and hash-chained. |
| Gap | A record saying calls were forwarded while the journal was down. |
| Checkpoint | A signed statement of the journal's head, kept outside the database. |
| Verifier | A separate program that checks a journal export offline. |
| Canonical form | The single byte sequence a JSON value is hashed as (RFC 8785). |
| Redacted view | The shape of the arguments without their values. |
