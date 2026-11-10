# Threat model v0

What doorward protects, from whom, and what it does not protect. Version 0
covers Mode A in detail and names what Modes B and C add. It is revised
before the first step of each later phase.

## The system

```
 agent / MCP client ──HTTP──▶ doorward ──HTTP──▶ upstream MCP server
        (1)                  │      │                    (3)
                             ▼      ▼
                         journal   logs
                      (PostgreSQL)  (2)
                             │
                             ▼
                    export, checkpoints ──▶ the firm's own storage, SIEM (4)
```

Trust boundaries:

1. **Agent to doorward.** Everything the agent sends is untrusted: the
   body, the headers, the client's description of itself, and in Mode A
   the claims inside its token.
2. **Doorward to its database and logs.** People other than doorward's
   operator can read and write them: database administrators, log
   platform users.
3. **Doorward to the upstream.** The upstream is the firm's own, and
   still not trusted to describe itself: tool annotations and error texts
   are untrusted input.
4. **Journal to the reader.** An auditor reads an export on another
   machine and trusts neither doorward nor its database.

## Assets

| Asset | Why it matters | From |
|---|---|---|
| Journal integrity | The journal is the evidence. A record that can be changed unnoticed proves nothing. | M1 |
| Journal completeness | A missing record is as bad as a false one. | M1 |
| Credentials in transit | In Mode A the agent's token for the upstream passes through doorward. | M1 |
| Personal and business data in arguments | Arguments name customers, accounts and amounts. | M1 |
| The agent's path to its tools | Doorward is an extra hop; when it fails, work stops. | M1 |
| Checkpoint signing key | Whoever holds it can sign a false head of the journal. | M2 |
| Rule set integrity | A changed rule changes what is allowed. | M2 |
| Upstream credentials at rest | From Mode B doorward holds them instead of the agent. | M3 |
| Approval integrity | An approval must cover the exact call a person saw. | M4 |

## Adversaries

| | Who | Can |
|---|---|---|
| A-1 | A manipulated agent (prompt-injected, or simply wrong) | Send any bytes to doorward, as often as it likes, with the credentials it holds |
| A-2 | An insider with database access | Read, change and delete rows; not sign checkpoints, not change the binary |
| A-3 | A compromised developer laptop | Use every credential on it, call upstreams directly, read local configuration |
| A-4 | A network attacker | Read and change traffic that is not protected by TLS; replay what they captured |
| A-5 | A compromised or careless upstream | Lie in tool annotations and descriptions; answer with hostile content |
| A-6 | A reader of logs or exports without a need to know | See whatever those contain |

## Threats

| ID | Threat | Adversary | Mitigation | Step | What remains |
|---|---|---|---|---|---|
| T-1 | A record is rewritten after the fact | A-2 | Hash chain (I-7); independent verifier; signed checkpoints kept outside the database | A3, A4, A18 | Before A18, a full rewrite of the chain is detected only against an earlier export. After it, records newer than the last checkpoint can still be replaced. |
| T-2 | Records are deleted, or the tail is cut off | A-2 | Dense `seq`; checkpoints name the head; the database role doorward uses cannot UPDATE or DELETE | A3, A18 | A database superuser is not bound by the role. Deletion after the last checkpoint is not detected until the next one. |
| T-3 | Calls pass while nothing is recorded, and nobody notices | Failure, A-2 | Gap records, health status, alert line (I-5) | A10 | The count in a gap record is lost if doorward crashes during the outage; the gap itself is still recorded on restart. |
| T-4 | The agent calls the upstream directly and never touches doorward | A-1, A-3 | None in Mode A. From Mode B the agent no longer holds the upstream credential; the firm's network policy must refuse other paths. | B5 | Real and stated to every pilot: doorward sees only what passes through it. |
| T-5 | Doorward and the upstream read one message differently, so the record describes a call that was not the one executed | A-1 | Forward the bytes received (I-8); decide on a copy; treat duplicate member names, invalid UTF-8 and batches as unread (I-9); exact numbers only (P-1); member names matched exactly, never case-insensitively | A2, A5 | An upstream with a lenient or unusual JSON parser can still differ on input doorward accepts. Fuzzing narrows this; it does not close it. |
| T-6 | An agent claims to be another agent or another person | A-1, A-3 | Mode A records what was claimed with grade `asserted` and never decides on it (I-1). Verified from Mode B. | A7, B1 | In Mode A attribution is only as good as the claim. Reports say so on every line. |
| T-7 | A credential passing through doorward ends up in the journal or a log | A-6 | Never written anywhere (I-10); headers are not logged, including on error paths; a test searches the journal and the logs for the test credentials | A5, B5 | A core dump or a debugger on the host exposes memory. Host security is the operator's. |
| T-8 | Argument values leak through the journal | A-2, A-6 | Redacted view and hash by default (I-11); full capture only per tool | A8 | A hash of a low-entropy value (a short ID, a small amount) can be guessed by trying candidates. See open question 1. |
| T-9 | A hostile string becomes code: script in the HTML report, a forged line in a log, an injected query | A-1, A-5 | Strings are data (P-3): escaped in reports, parameters in SQL, structured logs; length limits on agent-controlled fields | A5, A9 | — |
| T-10 | Doorward is made to exhaust itself: huge bodies, streams that never end, many slow connections | A-1, A-4 | Body size limit; deadlines on every wait; bounded queues | A5, B3 | A flood from a valid agent still costs the upstream; rate limits are not in the plan. |
| T-11 | Doorward is used to reach hosts it should not | A-1 | Upstreams come only from configuration (P-2); a request cannot name a destination | A5 | — |
| T-12 | Traffic is read or changed on the wire | A-4 | TLS to the upstream with certificate verification; TLS in front of doorward is the deployment's, and the quick start says so | A5, A11 | A non-production pilot on plain HTTP exposes tokens on that network. |
| T-13 | A stolen bearer token is replayed | A-3, A-4 | None before Mode C. Short token lifetimes are the identity provider's. | C2 | Stated in the roadmap as residual until proof of possession. |
| T-14 | An upstream's annotations mark a destructive tool as read-only | A-5 | Annotations only suggest a tier; a person confirms it; an unknown tool is never `read` by default | A13 | A person can confirm wrongly. |
| T-15 | A rule is changed directly in the database | A-2 | The rule set version on every record is a digest of the rules in force; changes are journal records | A14, E3 | Between A14 and E3 a change is visible as a new version with no record of who made it. |
| T-16 | The clock is wrong or set back, so records carry false times | A-2, failure | `ts` is doorward's own clock; its source is documented; checkpoints carry their own time; order is given by `seq`, not by `ts` | A19 | A wrong clock gives wrong times. Order and integrity do not depend on it. |
| T-17 | The verifier agrees with a faulty writer because they share code | — | The verifier is its own module with minimal dependencies, tested against golden journals | A4 | A shared misreading of this spec. Reduced by the review of the spec itself. |
| T-18 | A dependency or a release is tampered with | — | The domain and use cases use the standard library alone; signed releases; a weekly vulnerability check | A1, E5 | The Go toolchain and the standard library are trusted. |
| T-19 | An approver is shown one call and approves another | A-1 | Out of v0. The approval is bound to the canonical call and rendered from it. | B8, B9 | Revised before M4. |

## Out of scope

- What the model decides: prompt injection, a poisoned tool description, a
  hijacked goal. Doorward bounds what a manipulated agent can do; it does
  not detect manipulation.
- What an upstream does with a call doorward let through.
- Calls that never reach doorward (T-4).
- An attacker who controls the host doorward runs on, or its binary.
- Availability under a deliberate flood.

## Open questions

1. **Plain or keyed hashes of arguments (T-8).** SHA-256 can be recomputed
   by anyone, which is what lets an auditor check that a given call
   matches a record, and what lets an insider test guesses. A keyed hash
   (HMAC) stops guessing and makes the check depend on a key. Proposed:
   plain SHA-256 in v1, as the roadmap has it, with the residual risk in
   the pilot's data inventory; revisit if a partner's data protection
   officer objects.
2. **The database role in T-2.** Whether doorward runs its migrations
   under a separate, more privileged role than the one it serves with.
   Proposed: yes; decided with A3.
3. **TLS in front of doorward (T-12).** Whether doorward terminates TLS
   itself or always sits behind the firm's ingress. Proposed: both
   supported, plain HTTP only when bound to loopback or switched on
   explicitly; decided with A5.
