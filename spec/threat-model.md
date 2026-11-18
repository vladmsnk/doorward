# Threat model v0

Covers Mode A in detail. Revised before each later phase starts.

## The system

```
 agent ──HTTP──▶ doorward ──HTTP──▶ upstream MCP server
                  │    │
                  ▼    ▼
              journal  logs
                  │
                  ▼
        export, checkpoints ──▶ the firm's storage and SIEM
```

| Boundary | What is untrusted |
|---|---|
| Agent → doorward | Body, headers, the client's description of itself, token claims (Mode A). |
| Doorward → database, logs | Other people can read and write them. |
| Doorward → upstream | The upstream's tool annotations and error texts. |
| Journal → reader | An auditor trusts neither doorward nor its database. |

## Assets

| Asset | From |
|---|---|
| Journal integrity: no record changed unnoticed | M1 |
| Journal completeness: no record missing unnoticed | M1 |
| Credentials passing through (the agent's token, in Mode A) | M1 |
| Personal and business data in arguments | M1 |
| The agent's path to its tools (doorward is an extra hop) | M1 |
| Checkpoint signing key | M2 |
| Rule set integrity | M2 |
| Upstream credentials held by doorward | M3 |
| Approval integrity | M4 |

## Adversaries

| Who | Can |
|---|---|
| Manipulated agent | Send any bytes, any number of times, with the credentials it holds. |
| Database insider | Read, change, delete rows. Cannot sign checkpoints or change the binary. |
| Compromised laptop | Use every credential on it and call upstreams directly. |
| Network attacker | Read, change and replay traffic not protected by TLS. |
| Bad upstream | Lie in tool annotations; answer with hostile content. |
| Curious reader | See whatever logs and exports contain. |

## Threats

| ID | Threat | By | Mitigation | Step | Remains |
|---|---|---|---|---|---|
| T-1 | A record is rewritten | Database insider | Hash chain; independent verifier; signed checkpoints outside the database | A3b, A4, A18 | Before A18, a full rewrite shows only against an older export. After, records newer than the last checkpoint can be replaced. |
| T-2 | Records are deleted or the tail cut | Database insider | `seq` without holes; triggers refuse UPDATE, DELETE and TRUNCATE for every user; doorward can run as a user with INSERT and SELECT only; checkpoints name the head | A3b, A18 | The table's owner can remove the triggers; the check at start finds what was changed, a checkpoint will find what was cut from the end. |
| T-3 | Calls pass unrecorded and nobody notices | Failure, database insider | Gap records; health status; alert line | A10 | A crash during the outage loses the count, not the gap. |
| T-4 | The agent calls the upstream directly | Agent, laptop | None in Mode A. Mode B takes the upstream credential away from the agent; the firm's network must block other paths. | B5 | Doorward sees only what passes through it. Said to every pilot. |
| T-5 | Doorward and the upstream read a message differently | Agent | Forward the bytes received; decide on a copy; duplicate members, bad UTF-8 and batches count as unreadable; exact numbers only; member names matched exactly, and a read name in another case counts as unreadable | A2, A5 | An upstream with an unusual JSON parser can still differ. |
| T-6 | An agent claims to be someone else | Agent, laptop | Mode A records the claim as `asserted` and never decides on it. Verified from Mode B. | A7, B1 | In Mode A attribution is as good as the claim. Reports say so. |
| T-7 | A credential lands in the journal or a log | Curious reader | Never written; headers never logged, also on errors; a test searches journal and logs for the test credentials | A5, B5 | Memory dumps on the host. |
| T-8 | Argument values leak through the journal | Database insider, curious reader | Redacted view and hash by default; full capture per tool only | A8 | A hash of a short ID or a small amount can be guessed by trying values. |
| T-9 | A hostile string becomes code (script in a report, forged log line, injected query) | Agent, bad upstream | Escaped in reports; SQL parameters; structured logs; length limits | A5, A9 | — |
| T-10 | Exhaustion: huge bodies, endless streams, slow connections | Agent, network attacker | Body size limit; deadlines on every wait; bounded queues | A5, B3 | No rate limits. |
| T-11 | Doorward is used to reach other hosts | Agent | Upstreams come from configuration only | A5 | — |
| T-12 | Traffic is read or changed on the wire | Network attacker | TLS to the upstream, certificate verified; TLS in front is the deployment's job | A5, A11 | A pilot on plain HTTP exposes tokens. |
| T-13 | A stolen bearer token is replayed | Laptop, network attacker | None before Mode C | C2 | Residual until proof of possession. |
| T-14 | An upstream marks a destructive tool read-only | Bad upstream | Annotations only suggest; a person confirms; unknown is never `read` | A13 | A person can confirm wrongly. |
| T-15 | A rule is changed directly in the database | Database insider | Rule set version is a digest of the rules; changes are journal records | A14, E3 | Until E3 a change shows as a new version without an author. |
| T-16 | The clock is wrong or set back | Database insider, failure | Order comes from `seq`, not time; checkpoints carry their own time | A19 | Wrong clock, wrong timestamps. Order and integrity hold. |
| T-17 | Verifier and writer share a bug | — | Verifier is its own module; golden journals | A4 | A shared misreading of the spec. |
| T-18 | A dependency or release is tampered with | — | Standard library only in domain and use cases; signed releases; weekly vulnerability check | A1, E5 | Go toolchain is trusted. |
| T-19 | An approver sees one call and approves another | Agent | Not in v0. Approval is bound to the canonical call and rendered from it. | B8, B9 | Revise before M4. |

## Out of scope

- What the model decides: prompt injection, poisoned tool descriptions.
- What an upstream does with a call that was let through.
- Calls that never reach doorward.
- An attacker who controls doorward's host or binary.
- A deliberate flood.

## Open questions

| # | Question | Proposed |
|---|---|---|
| 1 | T-8: plain SHA-256 of arguments, or a keyed hash? Plain lets an auditor check a call against a record, and lets an insider test guesses. | Plain in v1. Name the risk in the pilot's data inventory. |
| 2 | T-2: separate database roles for migrations and for serving? | Applied in A3b: optional, described in the journal spec. Should it be required? |
| 3 | T-12: does doorward terminate TLS itself? | Support both. Plain HTTP only on loopback or by explicit switch. Decide in A5. |
