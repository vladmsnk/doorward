# Roadmap: Doorward v2

Core value and an incremental roadmap for an agent access-control layer for
fintech. This is the plan work follows: one step per pull request, in
order, each with its tests and a "how to validate" section, stopping at a
gate until the gate is passed.

The regulatory citations in section 3 and the market statements in the
TL;DR and section 7 are recorded as researched. Each is checked against its
primary source before it appears in customer-facing material (step A17).

## Where we are

Order changed on 16 Nov 2026: build what runs end to end first, harden it
after. Changed again on 18 Nov 2026: the journal is in PostgreSQL from the
start, and the audit is read in a web UI, not from files or the command line.

| Order | Step | State |
|---|---|---|
| 1 | A0 Spec pack, A1 Skeleton | done; the outside review of the spec pack is open |
| 2 | A2 Canonical encoder; record types, digests, chain | done |
| 3 | A3a Journal file | done, then replaced by A3b |
| 4 | A8 Redaction, without paths kept in clear | done |
| 5 | A5 Pass-through proxy | done, except the test of an OAuth-protected upstream with Claude Code and VS Code |
| 6 | A7 Attribution, from the token, `clientInfo` and `User-Agent`; no source address | done |
| 7 | A9 Inventory report | done, then moved into the audit UI |
| 8 | A11 Quick start: `make demo` with Docker, a demo tool server, flags instead of a YAML file | done |
| 9 | A3b Journal in PostgreSQL | done: one chain across several instances; the database refuses UPDATE, DELETE and TRUNCATE |
| 10 | Audit UI: overview, calls, one record, export, verify. It replaces A9's command-line report | done. **The first demo is a complete service** |
| 11 | A4 Verifier, A6 Outcome records, A2c Record checked against the schema, A10 Logging-failure detection | **next**: hardening, before M1 exits |

The v1 implementation was removed. It stays in the history up to commit
`b10976c` and on the branch `deprecated-v1`.

---

**Build the record first, then the decision.** The product's core value for a regulated financial firm is that every AI-agent call to its tools is attributed, judged by a deterministic and versioned rule set, and written to a journal the firm can verify itself. That same record is the evidence a DORA supervisor, internal audit or a bank vendor-risk reviewer asks for. Ship Mode A (observe-only proxy plus verifiable journal plus one report) as a walking skeleton in about 3–4 weeks. Move to gateway enforcement (Mode B) only by switching already-recorded "would have denied" rules to enforced, one rule class at a time. Start the endpoint sidecar (Mode C) only after a design partner shows that stdio or local agents are their real exposure.

## TL;DR

- **Core value = time-to-evidence, then time-to-control.** A fintech should get a verifiable inventory of "which agent, on whose behalf, called which tool with what" within a day of installing, outside production. It should be able to enforce least privilege, a kill switch and four-eyes approval on named critical operations within weeks. All of it rests on one invariant: attributed → deterministically decided → tamper-evidently recorded. No binding EU text names AI agents, so every regulatory mapping in this report is an interpretation of general ICT access-control and logging rules (DORA, RTS 2024/1774 Arts. 12, 20, 21) and produces *evidence*, never "compliance".
- **One core, three modes.** Mode A = forward and record (zero behaviour change). Mode B = the same pipeline with the customer's IdP token validated, upstream credentials injected and selected rule classes enforced. Mode C = a managed sidecar that adds device-bound proof-of-possession and coverage of local stdio servers. The record schema, the rule engine and the journal never change between modes; only `enforcement` flags and the "identity grade" field do.
- **Narrow hard and gate everything.** Drop the self-built OAuth authorization server, consent pages and Merkle proofs from year one. Defer budgets, ID-JAG/EMA, token vault, WebAuthn countersigning and egress enforcement behind explicit customer-discovery gates. The market is crowded and incumbents are moving fast: Microsoft Entra Agent ID is listed as generally available in Microsoft's Entra release notes (secondary sources date GA to April 2026, some to 1 May 2026); Okta ships Cross App Access; and agentgateway, which Solo.io donated to the Linux Foundation in Aug 2025, became an Agentic AI Foundation project in Jun 2026. The defensible slice is a self-hosted product that is observe-first, produces independently verifiable evidence and supports business mandates (argument limits, four-eyes) for financial operations. That slice is narrow and must be validated with design partners before Mode B approvals are built.

---

## 1. Core value

**In a few sentences.** Doorward v2 is a self-hosted layer between AI agents and a financial firm's own tools (MCP servers first, HTTP APIs later). It answers four questions about each agent call, with evidence: who acted and on whose behalf, what they tried to do, what the rule said, and what happened. It is adoptable because it starts by changing nothing: one URL swap and the firm has an evidence trail. It becomes protective by switching recorded rules into enforcement. It is "compliant-ready" because its outputs map onto the access-control and logging duties regulators already impose. Those duties are DORA's RTS on ICT risk management (Commission Delegated Regulation (EU) 2024/1774), which requires financial entities to log "logical and physical access control… and identity management" events and to protect logs "against tampering, deletion, and unauthorised access". They are not AI-specific rules.

**The paragraph.** A bank's second line, internal audit or a JST inspector does not buy "AI-agent protection"; they ask for evidence that access is least-privilege, attributable, reviewed, revocable and logged in a tamper-protected way, and that a major incident can be reconstructed fast enough for DORA's reporting clock (initial notification within 4 hours of classification and no later than 24 hours from awareness under Delegated Regulation (EU) 2025/301 Art. 5). AI agents break those controls in a specific way: they act through shared service accounts or borrowed human tokens, so the firm cannot say which agent did what for whom. "Fast" therefore means two measurable things: **time-to-evidence** (hours from install to a verifiable agent/tool/operation inventory and journal, with no production risk) and **time-to-control** (days from "we saw it" to "we enforce it", by switching a recorded rule rather than writing new policy). "Compliant" means the artefacts are shaped for the reviewer: a journal with an offline verifier, signed checkpoints the customer can anchor in its own WORM storage, access-review exports, approval records, kill-switch records and an incident reconstruction pack.

**The single invariant (the "trusted core").**
> Every agent call that passes through the layer is (1) attributed: agent, principal, on-whose-behalf, device, each with an *identity grade* saying how it was proven; (2) evaluated by a deterministic, versioned rule set whose version is stamped on the record; and (3) appended to a hash-chained journal *before* the call's outcome is returned to the agent. In enforce mode a call that cannot be recorded is not executed. The journal is the evidence; everything else is a view of it.

**Deliberately NOT the value:** prompt-injection detection or model guardrails (the layer only bounds what a manipulated agent can do); a full MCP gateway or tool marketplace; an identity provider or OAuth authorization server (use the customer's Entra/Okta/Keycloak); an LLM making authorization decisions (refuted; model output is never authorization); a general-purpose policy language; DLP or content scanning; consumer-agent identity (Visa/Cloudflare territory); a SaaS control plane in year one.

---

## 2. The adoption ladder: Mode A → B → C on one core

All three modes share the same pipeline: **ingress → parse (copy) → attribute → evaluate rules → [enforce?] → forward → record outcome → journal**. They differ only in what is trusted at "attribute" and whether "enforce" is active.

| | **Mode A: Observe** | **Mode B: Gateway enforcement** | **Mode C: Full cycle (endpoint sidecar)** |
|---|---|---|---|
| Customer installs | One container/binary + PostgreSQL in non-prod; changes the MCP server URL in managed client config (Claude Code `managed-mcp.json`/`allowedMcpServers`, VS Code/Copilot `allowedMcpServers`, Codex `requirements.toml`, Cursor Enterprise MCP allowlist) to the proxy URL | Same binary; registers the gateway as a resource (audience) in its IdP; moves the upstream credential from agent config into the gateway | Signed sidecar package pushed by MDM (Jamf/Intune); managed client config points at the local sidecar; device enrolment |
| What changes for agents/users | Nothing; bytes forwarded unchanged | Agents must present an IdP-issued token for the gateway; refused calls come back as MCP tool errors; tools/list filtered | Agents talk to localhost; local stdio servers are launched via the sidecar; users enrol their device once |
| Risk taken on | Proxy is an extra hop (availability, latency); observe records contain sensitive arguments (mitigated by redaction-by-default) | False denials break agent workflows; gateway availability becomes a dependency (fail-closed) | Endpoint software on employee machines (change management, support load, OS update breakage) |
| Day 1 | Live inventory: agents (asserted), users (asserted), servers, tools, call counts; verifier passes | Tool allow-lists enforced for one agent; kill switch | Device-bound identity on calls from enrolled laptops |
| Week 1 | Would-have-denied report against a draft rule set seeded from tool annotations; SIEM feed | Credential injection (agent no longer holds the upstream secret); argument limits in shadow | Local stdio servers covered |
| Month 1 | Evidence pack v0 with signed checkpoints; least-privilege suggestions | Approvals bound to exact calls; four-eyes on one critical op; access-review export | Managed rollout to a pilot group |
| AIMM level supported | Inventory/attribution *inputs* to L1, **not L1**: L1 requires an independently enforced authorization boundary | L1 fully; most of L2 (bounded operations, limits, expiry from IdP tokens, approvals); L3 *parameters enforced at the boundary* and *credentials out of the agent*, but not L3 sender-constraint (bearer tokens) | Adds the L3 sender-constraint (proof-of-possession key held by sidecar, outside the model's reach); hardware non-exportable key is an L4 ingredient |
| Honest limits | Identity is self-asserted (token claims unverified, clientInfo); cannot see calls that bypass the proxy; no protection | Cannot see calls that never reach it (agent using its own credential directly, local tools, shell); bearer tokens can be replayed if stolen | Claude Code's own docs say its sandbox "covers shell commands only. Claude's file tools, MCP servers, and hooks run outside it", so the sidecar is a configuration-enforced chokepoint, not an OS-level one, unless egress enforcement (C5) is added |

**Why this ladder is real, not marketing.** Every successful "observe first" security control works this way: WAF count mode, OPA decision logs with dry-run, Kubernetes admission audit→enforce, Istio AUDIT. The pattern succeeds when the observe-mode artefact is the same object that later enforces, so switching is a configuration change with a diff, not a migration. That is why the rule set is evaluated (in shadow) from Mode A milestone M2 onward, and why each record carries `would_decision` and `enforced_decision` separately.

---

## 3. Regulation-to-evidence map

Legend: **D** = direct textual hook (the text requires this kind of artefact for ICT access/logging generally); **I** = interpretive (an agent-specific reading of a general requirement); **C** = context only (non-binding guidance or supervisory letter). None of these names AI agents' access in binding text. The product produces evidence; the firm remains responsible for compliance.

| Requirement (citation, status) | Type | Evidence artefact | Mode | Step |
|---|---|---|---|---|
| DORA (Reg. (EU) 2022/2554) Art. 8: identify and classify ICT and information assets; applies since 17 Jan 2025 | I | Agent, MCP server, tool and operation inventory with risk tiers; "first seen/last seen" | A | A9, A13 |
| DORA Art. 9(4): limit logical access to what is required; strong authentication (article text not re-fetched this session; verify point letters) | I | Per-agent allow-lists, enforced decisions, identity grade with IdP `acr`/`amr` captured | B | B1, B2 |
| RTS 2024/1774 Art. 20: identity management ensuring "unique identification and authentication of natural persons and systems" | D→I | Records with distinct agent identity vs human principal; no shared-account attribution | A (asserted) → B (verified) | A7, B1, B7 |
| RTS 2024/1774 Art. 21(a): access rights "based on need-to-know, need-to-use and least privilege" | D→I | Would-have-denied report; least-privilege diff (tools exposed vs used); enforced allow-lists | A→B | A14, A15, B2 |
| RTS 2024/1774 Art. 21(b): segregation of duties | I | Four-eyes approval records: two distinct natural persons, neither the requester | B | B10 |
| RTS 2024/1774 Art. 21(c): user accountability: limit generic/shared accounts, users identifiable for actions "at all times" | D→I | Every journal entry carries agent + on-behalf-of principal; shared-credential use flagged | A→B | A7, B7 |
| RTS 2024/1774 Art. 21(e): roles for granting, reviewing, revoking access; withdrawal "without undue delay"; privileged access on a need-to-use basis | D→I | Access-review export; kill-switch records with timestamp to effect; rule change history | B | B4, E1, E3 |
| RTS 2024/1774 Art. 21(f)(ii): strong authentication for privileged access and access to ICT assets supporting critical or important functions | I | Identity grade; per-rule minimum grade (e.g., "payments tool requires idp-verified + MFA amr") | B/C | B1, C2 |
| RTS 2024/1774 Art. 12(2): identify events to log, retention, measures to secure logs; log access-control and identity-management events; protect logging "against tampering, deletion, and unauthorised access"; "measures to detect a failure of logging systems" | D | Hash-chained journal; independent verifier; signed checkpoints exported to customer WORM; gap/failure records; configured retention | A | A3a, A3b, A4, A10, A18, A19 |
| DORA Art. 10 + RTS 2024/1774 Art. 24: detect anomalous activities | I | SIEM stream of decisions; would-deny/deny spikes; new-agent/new-tool events | A | A16 |
| DORA Arts. 17–19 + Delegated Reg. (EU) 2025/301 Art. 5 (4h after classification / ≤24h after awareness; intermediate within 72h; final within one month) + ITS (EU) 2025/302 templates | I | Incident reconstruction pack: all agent actions in a window/correlation, with verification proof | A/B | E2 |
| DORA Arts. 24–25: resilience testing | I | Customer-runnable negative test suite ("this agent cannot call X") with signed results | B | E4 |
| DORA Art. 28 (third-party risk, exit strategies) + ITS (EU) 2024/2956 (register of information) | I | Self-hosted Apache-2.0, open export formats, documented exit; if a support contract exists, the vendor is an ICT third-party provider the customer must register | all | Pilot kit |
| DORA Art. 16 + RTS 2024/1774 Title III: simplified framework for small/non-interconnected entities | I | Same artefacts, lighter: single-node deployment, default retention | A/B | A11 |
| ECB letter SSM-2026-0301 (7 Jul 2026; action plans due to JSTs by 31 Oct 2026): calls for "zero-trust principles, including continuous verification of users, devices, applications, application programming interfaces (APIs) and service accounts" and "robust access controls with least privilege, multi-factor authentication and comprehensive logging" | C | Supports the JST follow-up dialogue on action plans; per-call verification + logging for agent service accounts | B/C | B1, C2 |
| BaFin Orientierungshilfe zu IKT-Risiken beim Einsatz von KI (18 Dec 2025). BaFin's press release calls it "eine unverbindliche Hilfestellung", a non-binding aid for implementing DORA when using AI. It covers access control, data classification and human oversight of AI assistants | C | Same artefacts; human-oversight evidence via approvals | B | B8–B10 |
| EU AI Act Arts. 12, 14, 26 (logging, human oversight, deployer duties). Annex III high-risk obligations now apply from **2 Dec 2027** (Reg. (EU) 2026/1744, Digital Omnibus on AI, in force 27 Jul 2026) | I | Agent action logs and human-approval records as *inputs* to deployer log-keeping; relevant only where the agent is part of a high-risk system (e.g., creditworthiness) | B | B8, A18 |
| MAS Guidelines on AI Risk Management (issued 7 Oct 2026; Sections 3–4 apply from 7 Oct 2027, Sections 5–6 from 7 Oct 2028; agentic AI consultation signalled for 2027) | C→I | AI inventory, human oversight and cybersecurity lifecycle-control evidence | A/B | A9, B8 |
| CBUAE Guidance Note on responsible AI/ML (dated 23 Feb 2026; non-binding; inventory of AI models; firms "should not employ AI models that they have no control over") | C | Inventory and control evidence | A/B | A9, B2 |
| CSA AI Controls Matrix IAM-19 "Agent Access Restriction", AIS-11 "Agents Security Boundaries"; FINOS AI Governance Framework MI-18 "Agent Authority Least Privilege Framework" | C (questionnaire language) | Mapped evidence sheet per control | A/B | A17 |
| PCI DSS v4.0.1 Req. 7 (restrict access by need to know), 8 (identify users), 10 (log and monitor); ISO/IEC 27001:2022 A.5.15–5.18, 8.2, 8.15, 8.16; SOC 2 CC6/CC7 (not re-verified this session) | I | Same artefacts, re-labelled in the evidence sheet | A/B | A17 |
| EBA GL on ICT and security risk management: amended by EBA/GL/2025/02; for DORA-scope entities only the payment-service-user relationship section remains | n/a | Not a driver | — | — |
| PSD3/PSR (payment initiation by agents, SCA): final compromise texts published 23 Apr 2026; **not yet in force**; sources disagree on Official Journal timing (mid-2026 vs "expected by December 2026") | n/a | Do not build agent-SCA features; watch | — | — |

Not re-verified this session and therefore not mapped: UK FCA/PRA operational resilience and SM&CR, NIS2 specifics, SIG 2026 AI domain wording. Re-check before putting them into customer-facing material.

---

## 4. Design foundations to fix before any code

### 4.1 Minimal domain model (old seven documents → v1)

| Old document | v1 decision | Reason |
|---|---|---|
| Manifest | **Keep, slimmed**: `Tool` records (server, tool name, risk tier read/write/critical, argument paths of interest), seeded from `tools/list` annotations as *untrusted suggestions* | Needed for tier-based rules and inventory |
| Agent | **Keep**, as an `Actor` with kind = agent/human/service, `identity_grade`, owner, status | Attribution is the product |
| Mandate | **Merge into `Rule`**: subject selector (agent/group), tool selector, effect, optional argument constraints, optional approval requirement, `enforcement: shadow\|enforce` | One closed vocabulary; mandate-as-OAuth-scope deferred with the AS |
| Consent | **Drop** | Enterprise context; IdP and EMA remove consent screens |
| Grant (own JWT) | **Defer** | Customer IdP issues tokens; gateway is a resource server |
| Decision | **Keep as part of the journal record** (not a separate store) | One source of truth |
| Approval | **Keep, but only from M4** | Gated on discovery |

### 4.2 Record/journal schema rules

- One record per call *attempt*, with `logical_op_id` (hash of canonical call) separate from `attempt_id` (AIMM L4 retry distinction, cheap now).
- Fields: `seq`, `prev_hash`, `ts` (server time, plus clock-source note), `mode`, `actor{agent, principal, on_behalf_of, device, grade}`, `target{server, tool, operation_tier}`, `args{redacted_view, sha256_of_canonical}`, `rule_set_version`, `would_decision{effect, rule_id, reason_code}`, `enforced_decision`, `forwarded: bool`, `outcome{status, upstream_error, latency_ms}`, `correlation{traceparent}`, `schema_version`.
- Canonicalization: RFC 8785 (JCS) over the record body; SHA-256 chain; `schema_version` in every record; additive changes only within a major version; the verifier must accept all prior versions (golden files per version).
- Two records per call (decision written before forward, outcome after), linked by `attempt_id`. This keeps "decided" and "executed" distinct claims (AIMM principle) and means a crash leaves an explicit "outcome unknown".
- Arguments: default stored as redacted view + hash; full capture is opt-in per tool (GDPR; bank DPOs will ask).

### 4.3 Decision interface

Internal Go interface `Decide(ctx, Request) (Decision, error)`: pure, deterministic, no I/O except a read-only snapshot of rules and counters. Expose it over the network as the **AuthZEN Authorization API 1.0** evaluation endpoint (approved as an OpenID Final Specification, January 2026) only when a second PEP exists, i.e. the Mode C sidecar (step C3). Until then, an HTTP API is surface area with no customer.

### 4.4 Identity grades (policy input, recorded on every call)

`asserted` (unverified header, clientInfo or token claims, Mode A) → `idp-verified` (JWT signature/issuer/audience checked against the customer IdP, Mode B) → `idp-verified+mfa` (acr/amr present) → `device-bound` (proof-of-possession by an enrolled sidecar key, Mode C) → `device-bound-hw` (non-exportable Secure Enclave/TPM key). Rules may require a minimum grade per tool tier.

### 4.5 Fail-open vs fail-closed

| Situation | Mode A | Mode B/C (enforced rule) |
|---|---|---|
| Journal write fails | Forward; write a `gap` marker when storage returns; raise alert (the RTS Art. 12 logging-failure detection) | **Do not forward**; return tool error |
| Rule evaluation error | Forward; record `would_decision=error` | Deny |
| Upstream timeout | Record outcome `unknown` | Same; never auto-retry a write/critical op |
| Proxy down | Agent call fails (an extra hop). This is why Mode A pilots run outside production first | Same; document HA |

### 4.6 Threat model outline (write it before M1 code)

Assets: journal integrity, checkpoint signing key, upstream credentials (from M3), approval integrity. Adversaries: manipulated agent (prompt-injected), malicious insider with DB access, compromised developer laptop, network attacker. Key threats: journal rewrite by a DBA (mitigated by external checkpoints); bypass via direct upstream access (mitigated only by credential injection plus upstream network policy, an honest residual risk); parser differentials between what the proxy parsed and what upstream executes (forward the exact bytes evaluated; reject duplicate JSON keys); approval-view spoofing (Unicode confusables); replay of bearer tokens (residual until Mode C).

### 4.7 Trusted core vs disposable

**Trusted core (spec-first, threat-model note, line-by-line review, property tests, fuzzing):** canonicalization, journal append and verifier, JSON-RPC/MCP parsing of the evaluated copy, attribution and token validation, rule evaluation, enforcement switch, credential sealing/injection, approval binding, checkpoint signing, sidecar proof signing/verification. **Disposable:** reports UI, CLI formatting, docker-compose, notifications, demo upstreams, config importers.

### 4.8 Repository/CI conventions for a solo AI-assisted developer

- `/spec` holds a markdown spec per trusted-core package, written and reviewed *before* code; Claude Code may draft code, never the spec's invariants.
- Every PR at most ~400 changed lines of non-test Go; one trusted-core concern per PR; PR template includes "invariants touched" and "negative tests added".
- Tests: table-driven negative tests first; `go test -fuzz` for parsers and canonicalizer; property tests (`rapid` or `testing/quick`) for "chain verifies iff unmodified"; golden files for records and reports; race detector on; a separate verifier (own module, minimal dependencies) run in CI against every golden journal.
- Releases: reproducible builds, SBOM, signed artefacts (cosign), CHANGELOG with "evidence-affecting change" flag.
- Spend ≥50% of calendar time on discovery until gate G1 (the founder's own accepted rule).

How these conventions are applied day to day, together with the layer rule and the rule on comments, is in [CONTRIBUTING.md](../CONTRIBUTING.md) and [architecture.md](architecture.md).

### 4.9 Explicit non-goals (v1)

Not an IdP/AS; not a full MCP gateway (no aggregation/marketplace); no prompt or content inspection; no multi-tenancy; no hosted service; no general policy language; no consumer agents; no non-MCP HTTP APIs until a partner asks (gate G4).

---

## 5. The roadmap

Effort is focused days for one person. "Core" = trusted core; "Disp." = disposable. Each phase ends with an exit criterion and a demo. Discovery runs in parallel throughout.

### Phase M1: Walking skeleton of Mode A (≈ 3–4 weeks)

Demo: *An "invoice assistant" agent in a sandbox calls an internal `invoices` MCP server (list_invoices, get_invoice, create_payment_draft) through the proxy. The partner runs `doorward verify` on the exported journal and `doorward report inventory`.*

**To the first demo (≈ 12 days)**

| ID | Step (days) | Why | Build / explicitly left out | Deps | Validate (+ / −) | Unlocks | Core? / Seams |
|---|---|---|---|---|---|---|---|
| A0 | Spec pack (3) | Strong basis before code | Threat model v0, record schema v1 spec, glossary, fail-mode table / no code | — | Peer review by one external IAM person | Everything | Core / living docs |
| A1 | Repo + CI skeleton (1) | Reviewable increments | Go module, lint, race tests, fuzz job, release signing stub / no features | A0 | CI green; failing lint blocks merge | — | Disp. |
| A2 | Canonical record + RFC 8785 (2) | Evidence must be byte-stable | `record` package, JCS encoder, schema_version / no storage | A1 | + golden files; − fuzz: no panics, number edge cases, duplicate keys rejected | Art. 12 basis | Core / schema additive only |
| A3a | Journal file (2) | A first demo without a database | Append-only JSON Lines file behind the journal interface; single writer; a record is on disk before its call is forwarded; on start the last line must verify / no PostgreSQL, no rotation, no checkpoints | A2 | + 10k appends verify; − a second writer is refused; − a changed last line stops the start | First demo | Core / storage behind interface |
| A8 | Argument redaction by default (1) | GDPR and bank DPO | Redacted view (keys + types + selected paths) + SHA-256 of canonical args / no full capture | A2 | + hash stable across key order; − PII fixtures absent from DB | Pilot acceptability | Core |
| A5 | MCP Streamable HTTP pass-through, one upstream (3) | Zero-change install | Reverse proxy forwarding exact bytes; parse a *copy* for method/tool/args; supports 2025-11-25 and stateless 2026-07-28 framing; streams pass through unchanged; the decision record goes to the journal before the call is forwarded / no outcome records, no tools/list filtering, no auth | A3a, A8 | + conformance: real client works unchanged; − malformed JSON forwarded untouched in observe and recorded as `unparsed`; an OAuth-protected upstream is tried with Claude Code and VS Code and the result written down | Mode A | Core (parser) + Disp. (proxy glue) / transport adapter seam |
| A7 | Attribution v0, grade `asserted` (2) | Attribution before authorization | Extract unverified JWT claims (sub, azp/client_id, act), MCP clientInfo, user-agent, source IP / no validation | A5 | + known test tokens attributed; − garbage token → `unknown` actor, still forwarded | Art. 21(c) inputs | Core / grade enum fixed now |
| A9 | Inventory report (2) | First thing a reviewer wants | CLI → HTML/CSV: agents, principals, servers, tools, counts, first/last seen / no UI server | A3a, A7 | + golden report; − empty journal renders | Art. 8 (I) | Disp. |
| A11 | Quick start (2) | Design partner can run it alone | docker-compose, single YAML config, sample upstream, README / no Helm | A5, A7–A9 | Fresh VM to first verified journal in under 30 min | Pilot kit v0 | Disp. |

**Hardening, before M1 exits (≈ 9 days)**

| ID | Step (days) | Why | Build / explicitly left out | Deps | Validate (+ / −) | Unlocks | Core? / Seams |
|---|---|---|---|---|---|---|---|
| A4 | Independent verifier (2) | "Anyone can verify offline" | Separate tiny module reading JSON Lines export / no DB access | A2 | + verifies exports; − flipped byte, deleted line, reordered lines all fail with position | Auditor trust | Core |
| A6 | Outcome records for streamed and plain answers (2) | Record what happened, not just what was asked | Correlate response/stream end to `attempt_id`; outcome record / no result-content storage | A5 | + streamed responses unaffected (latency p99 overhead measured); − dropped stream → outcome `unknown` | AIMM "execution attempt" | Core |
| A2c | Record checked against the schema (1) | A broken record must never become evidence | `Seal` refuses a record that breaks `spec/record.md`: a missing member, a value outside its list, text that is not valid UTF-8 / no new members | A2 | − one refused record per rule | — | Core |
| A3b | Append-only journal on PostgreSQL (3) | The invariant | Same journal interface as A3a. Single-writer append with `seq`, `prev_hash`, one transaction per record; DB role without UPDATE/DELETE / no checkpoints yet | A3a | + 10k appends verify; − concurrent writers keep strict order; manual UPDATE detected by verifier | L1 evidence base | Core / storage behind interface (allows file/WORM later) |
| A10 | Logging-failure detection (1) | RTS Art. 12 "detect a failure of logging systems" | Gap markers, health endpoint, alert log line / no paging integration | A3a | + kill DB mid-run → gap recorded on recovery; − no silent loss in chaos test | Art. 12 (D) | Core |

**Exit M1:** one design partner (or friendly engineer at a fintech) runs it outside production against one MCP server; the verifier passes on their export.

### Phase M2: Observe that is worth keeping (≈ 3 weeks)

Demo: *"Internal support agent" with a CRM MCP server: the report shows it called `export_customers` 40 times though its role needs `get_customer` only; the would-have-denied report lists those calls under rule R3.*

| ID | Step (days) | Why | Build / left out | Deps | Validate | Unlocks | Core? / Seams |
|---|---|---|---|---|---|---|---|
| A12 | Multiple upstreams by path (1) | Real estates have >1 server | `/mcp/{server}` routing / no aggregation | A5 | + two servers isolated; − unknown path 404 recorded | — | Disp. |
| A13 | Tool catalogue from tools/list (2) | Safe-by-default tiers | Capture tools/list responses; propose tier: readOnlyHint→read, destructiveHint or unknown→write; human confirms; versioned / annotations never trusted for enforcement | A12 | + new tool appears as `unreviewed`; − tool description change → new version event | Art. 8 (I) | Core (tiering) |
| A14 | Rule set v0 in shadow (3) | Least privilege expressed as data | Closed vocabulary: subject selector × tool selector × effect (allow/deny), tier defaults, `enforcement: shadow`; rule_set_version stamped / no argument constraints yet | A13 | + property: same input+version → same decision; − overlapping rules resolve deny-overrides | Art. 21(a) | Core / vocabulary extended later, never a language |
| A15 | Would-have-denied + least-privilege report (2) | Converts observation to a decision | Per agent: tools exposed vs used vs would-deny; suggested rule diff / no auto-apply | A14 | golden report | Art. 21(a), (e) inputs | Disp. |
| A16 | SIEM export (2) | Banks live in Splunk/Sentinel | JSON Lines tail + syslog/OTLP logs; field dictionary / no OCSF yet | A3a | + Splunk/Sentinel ingest sample; − back-pressure doesn't block proxy | Art. 10 (I) | Disp. |
| A17 | Evidence pack v0 (2) | The "compliant" half of the value | Zip: journal segment, verifier binary, tool catalogue, rule versions, evidence sheet mapping to the Section 3 rows (DORA RTS, CSA AICM IAM-19, FINOS MI-18) / no certification claims | A4, A15 | Second-line reviewer at a partner can follow it unaided | Questionnaire answers | Disp. (content) |
| A18 | Signed checkpoints, externally anchored (3) | Defeats DBA rewrite; "enough" for first audits | Every N minutes sign (seq, head_hash, ts) with Ed25519 key from file/KMS outside DB; push to customer-chosen sink (S3 Object Lock bucket or SIEM) / no Merkle inclusion proofs, no RFC 3161 TSA | A3b, A4 | + verifier checks checkpoints; − DB rewrite after checkpoint detected | Art. 12 tamper protection (D) | Core / sink interface; Merkle can be added behind it |
| A19 | Retention and time (1) | Art. 12 retention; reconstructability | Configurable retention with deletion recorded as an event; clock-source documented / no legal hold | A3b | − deletion before retention refused | Art. 12 | Core |

**Gate G1 (before any Mode B work):** ≥2 design partners ran Mode A for ≥2 weeks on real (non-prod) agent traffic; ≥2 independently named a specific operation they want blocked or gated; one second-line/audit person said the evidence pack answers a real question. *Change of plan if:* nobody routes real agents through it (adoption friction → invest in client config templates, or pivot to an "evidence bridge" for AI vendors selling to banks); or partners only want reports (→ stay evidence-first longer and delay enforcement).

### Phase M3: Mode B, enforcement of read-level controls (≈ 4 weeks)

Demo: *The support agent's `export_customers` call is now refused with reason `R3.tool_not_permitted`; the kill switch disables the agent in under a second; the agent never sees the CRM API key.*

| ID | Step (days) | Why | Build / left out | Deps | Validate | Unlocks | Core? / Seams |
|---|---|---|---|---|---|---|---|
| B1 | Token validation as resource server (3) | Attribution becomes verified | Validate JWT from customer IdP (JWKS, iss, aud = canonical resource per RFC 8707, exp); serve RFC 9728 protected-resource metadata pointing to the customer IdP; grade `idp-verified(+mfa)` / no own AS, no token issuance | A7 | + Entra and Keycloak test tenants; − wrong aud, expired, alg=none, unknown kid all rejected when enforced | L1; Art. 20/21(f) | Core |
| B2 | Enforcement switch per rule class (2) | "Flip recorded rules" | `enforcement: enforce` per rule; refusals returned as MCP tool errors with reason code; tools/list filtered to permitted tools / no arguments yet | A14, B1 | + flip R3 only, others stay shadow; − enforced record written *before* refusal | L1 boundary; Art. 21(a) | Core |
| B3 | Fail-closed + outage test (3) | Old repo's load test found six durability bugs | Deadlines, bounded queues, DB-outage behaviour per §4.5, load test harness / no HA | B2 | − DB down → enforced calls refused, observe calls forwarded with gap | Pilot trust | Core |
| B4 | Kill switch (1) | Revocation "without undue delay" | Per agent/principal/tool disable, effective on the next call, recorded / no CAEP | B2 | + measured time-to-effect; − disabled agent with valid token denied | Art. 21(e) | Core |
| B5 | Upstream credential injection (3) | Agent cannot bypass what it has no key for | Sealed static secrets (AES-256-GCM, key outside DB) injected per upstream; agent's token stripped / no per-user OAuth vault | B1 | + upstream receives only gateway credential; − credential never in records or logs (grep test) | L3 "credentials out of agent runtime" | Core |
| B6 | Who-on-behalf (1) | Delegation is the regulator's question | Record `sub` vs `act`/`azp`; flag tokens where agent uses a human's token directly / no RFC 8693 exchange | B1 | + fixtures for each pattern | Art. 21(c) | Core |
| B7 | Argument constraints, shadow then enforce (3) | Business mandates, not just scopes | equals / one_of / max / min / prefix on JSON Pointer paths, exact decimals; reason codes / no regex, no expressions | B2 | + property tests on decimal comparisons; − type confusion ("1000" vs 1000) denied | L2/L3 parameters | Core / new operators added one at a time |

**Exit M3:** a partner enforces at least one rule class in a non-prod or low-risk prod path for two weeks with zero unexplained denials.

**Gate G2 (before approvals and limits):** ≥2 partners named a write/critical operation (e.g., payment draft above threshold, customer data export, production deploy) and the approval channel they would accept. *Change of plan if* nobody wants human-in-the-loop (→ skip M4 and invest in Mode C or evidence v1).

### Phase M4: Critical operations (≈ 3 weeks; build only after G2)

Demo: *The invoice agent calls `create_payment(amount=12500 EUR, iban=…)`; the gateway returns "approval required"; two named approvers (neither the requester) see the rendered canonical call, approve, and the agent's retry of that exact call executes once; a changed IBAN on retry is refused.*

| ID | Step (days) | Why | Build / left out | Deps | Validate | Unlocks | Core? / Seams |
|---|---|---|---|---|---|---|---|
| B8 | Approval bound to exact call (3) | Human oversight that survives agent retries | `approval_required` decision; approval keyed to `logical_op_id` hash; single-use; expiry; completion by client retry / no MCP elicitation, no CIBA | B7 | − altered argument, replay, and expired approval each refused; + exactly-once under concurrent retries | L3/L4 approval binding; AI Act Art. 14 inputs | Core |
| B9 | Approver page with OIDC login (2) | Approvers are natural persons | Minimal server-rendered page; rendering from the canonical form; Unicode confusable flagging (UTS #39 skeleton) / no mobile app | B8 | − agent identities cannot approve; − homoglyph IBAN flagged | L4 ingredient | Core (rendering), Disp. (HTML) |
| B10 | Four-eyes (2) | Segregation of duties | Two distinct approvers, neither requester; invalidated by rule-set change / no quorum >2 | B9 | − same person twice refused; − policy change voids pending approvals | Art. 21(b); L4 | Core |
| B11 | Approval notifications (1) | Humans must know | Webhook to Teams/Slack / no interactive buttons | B8 | + webhook fired once | — | Disp. |
| B12 | Aggregate limits (3, **only if G2 names amounts**) | "€50k/day per agent" mandates | Count/sum per agent/principal/day, atomic in PostgreSQL, counted across retries / no monthly windows, no hierarchy | B7 | + concurrency test: 100 parallel calls never exceed the limit | L2 aggregate limits | Core |

### Phase M5: Pilot-grade evidence and operations (≈ 3 weeks)

Demo: *An auditor receives an incident pack for "agent X, 14:00–16:00" and verifies it offline; a quarterly access review lists every agent, its rules, usage and the reviewer's sign-off.*

| ID | Step (days) | Why | Build / left out | Deps | Validate | Unlocks | Core? / Seams |
|---|---|---|---|---|---|---|---|
| E1 | Access review export (2) | Art. 21(e) reviewing | Per agent: rules, last used, unused permissions, reviewer attestation recorded in journal / no workflow engine | B2 | golden export | Art. 21(e) | Disp. |
| E2 | Incident reconstruction pack (3) | DORA clock | Query by window/agent/trace → bundle with verification proof and field mapping to the ITS 2025/302 incident-report fields the firm fills in / no auto-submission | A17 | + rebuild in <10 min for 1M records | Arts. 17–19 (I) | Disp. |
| E3 | Admin changes journalled (2) | Change-management logging category in Art. 12 | Every rule/config change is a journal record with actor / no GitOps | A3b | − direct DB rule edit detected (hash of active rule set mismatch) | Art. 12 | Core |
| E4 | Customer-runnable negative test suite (2) | Testing evidence | `doorward selftest` replays "must deny" cases against live config, signs the results / no pentest | B2 | + fails when a rule is loosened | Arts. 24–25 (I) | Disp. |
| E5 | Helm chart, hardened image, SBOM, signed releases (3) | Bank platform onboarding | Non-root distroless image, Helm values, cosign signatures / no operator | A11 | Installs on kind and OpenShift-like restricted SCC | Pilot kit | Disp. |
| E6 | Active-passive HA doc + test (2) | Gateway is now on the path | Two replicas, leader-held journal writer, documented RTO / no multi-region | B3 | Failover test with no chain fork | Pilot kit | Core (writer election) |

### Mode C ladder: endpoint sidecar (≈ 6–8 weeks; build only after G3)

**Gate G3:** ≥1 partner says their real exposure is coding agents or local stdio servers on laptops (the gateway can't see these), and has MDM to push a package. *Change of plan if* exposure is server-side agents only (→ do workload identity (SPIFFE/K8s) instead of a laptop sidecar).

**First target: macOS + Claude Code**, then VS Code/Copilot on macOS, then Windows. Reasons: Claude Code exposes MDM-lockable managed settings and `managed-mcp.json` with exclusive control; VS Code/Copilot enterprise MCP allowlists went GA on 6 Aug 2026 across Copilot app, CLI and VS Code; Cursor's sandboxed MCP network controls do not run on Windows ("Windows doesn't support this sandbox"), and engineering laptops at fintechs skew macOS. Codex supports admin-enforced `requirements.toml` MCP allowlists matching stdio servers by command and HTTP servers by URL.

| ID | Step (days) | Why | Build / left out | Deps | Validate | Unlocks | Core? / Seams |
|---|---|---|---|---|---|---|---|
| C1 | Sidecar forwarder (3) | Same core on the endpoint | Local HTTP MCP endpoint → gateway; stamps OS user and device ID; grade `asserted` / no keys | B1 | + Claude Code works unchanged via localhost; − sidecar down = calls fail (no direct fallback) | Coverage | Disp. (glue) |
| C2 | Device-bound key + proof-of-possession (5) | L3 sender constraint without client support | Key in Secure Enclave (via small signed Swift helper) or software key flagged as such; sidecar signs a DPoP-format (RFC 9449) proof plus a content digest (RFC 9530) of the body per request; gateway verifies and binds to the enrolled device; grade `device-bound(-hw)` / no client-side DPoP (no major coding agent supports it; MCP's DPoP profile SEP-1932 is still in review) | C1 | − replayed proof, altered body, unenrolled key, and clock skew beyond window all refused | L3; L4 key ingredient | Core |
| C3 | stdio wrapping via AuthZEN (4) | Local tools are invisible to the gateway | `doorward-sidecar wrap -- <server cmd>` launches stdio servers; for each tools/call asks the gateway PDP over the AuthZEN 1.0 evaluation API and journals remotely; local queue if offline (observe) / deny (enforce) | C2 | + managed-mcp.json entry pointing at the wrapper; − offline + enforce → denied | Coverage of local MCP | Core (PEP logic) |
| C4 | Managed distribution (4) | Fleet rollout | Notarised pkg, Jamf/Intune profile, templates for Claude Code `managed-mcp.json` + `allowManagedMcpServersOnly`, VS Code `allowedMcpServers`, Codex `requirements.toml`; enrolment flow via customer OIDC / no auto-update service | C3 | + fresh managed Mac enrolled in <5 min; − user-added MCP server not loaded | Mode C pilot | Disp. |
| C5 | Egress enforcement (**later, only if asked**, 10+) | Close the "agent goes direct" gap | macOS Network Extension content filter allowing agent processes only to the sidecar/gateway; Windows WFP later / Linux eBPF not before demand | C4 | Red-team: agent with a stolen key cannot reach upstream | Toward L4 | Core |

Honest limits of C1–C4: they enforce identity binding for traffic routed by managed configuration. A user with admin rights, a non-managed agent, or a shell command calling an API directly is out of scope without C5. Claude Code's sandbox itself states that local MCP servers and hooks "run with your full access". Note also the Claude Code sandbox trap: setting a custom `httpProxyPort` makes the built-in domain allowlist "stop applying to that traffic"; use `HTTPS_PROXY` instead.

### Later / only if a design partner asks (one-line reasons)

- **HTTP API (non-MCP) gateway**: needs per-API operation mapping; gate G4 = partner names the API.
- **Budgets beyond B12 (monthly, hierarchical)**: only payments-type partners need them.
- **Merkle tree (RFC 6962/Tessera-style) inclusion proofs**: signed checkpoints satisfy first audits; add behind the sink interface when a third party needs per-record proofs.
- **RFC 3161 / eIDAS qualified timestamps on checkpoints**: cheap add-on once an auditor asks for trusted time.
- **MCP elicitation as an approval channel; MCP Tasks; CIBA**: retry-based approval works with all clients today.
- **WebAuthn-countersigned approvals**: strong for L4, but approver UX and key enrolment are heavy.
- **ID-JAG / MCP Enterprise-Managed Authorization (stable extension since 18 Jun 2026; ID-JAG still IETF draft -04)**: accept ID-JAG-derived tokens once partners' IdPs ship it. Okta's status is unclear: its developer blog (updated 30 Jun 2026) called Cross App Access "an Early Access (EA) feature", while a secondary changelog reports Okta Agent SSO reached GA on 24 Aug 2026, so confirm with Okta.
- **Per-user upstream OAuth token vault**: needed only for SaaS upstreams with per-user consent.
- **RFC 8693 token exchange / Transaction Tokens / identity chaining**: multi-hop delegation (AIMM 5.5); later.
- **Workload identity (SPIFFE/K8s) for server-side agents**: alternative to Mode C if G3 fails.
- **OCSF export, crypto-erasure, legal hold**: after SIEM JSON proves insufficient.
- **Approve-for-a-window, quorum >2, Shared Signals CAEP/RISC**: refinements after four-eyes is used.

### Not doing (with reason)

- **Own OAuth authorization server, consent pages, DCR/CIMD client registration**: the customer IdP owns this. The MCP 2026-07-28 spec says "Dynamic Client Registration is deprecated. New implementations should use Client ID Metadata Documents instead", and EMA removes consent screens.
- **LLM-based authorization or policy scoring**: deterministic engine only.
- **Embedding Cedar/OPA as the primary engine**: a closed vocabulary is reviewable line by line; AuthZEN keeps an exit to external PDPs.
- **Auto right-sizing that applies changes**: suggestions only; humans apply.
- **Multi-tenant SaaS in year one**: banks want self-hosted; a SaaS doubles the security surface.
- **Prompt-injection/content guardrails, DLP**: crowded, and not the invariant.
- **Agent-SCA/PSD3 payment flows**: law not yet in force.

---

## 6. Pilot kit

| Item | Mode A non-prod pilot | Mode B pilot | Ready at |
|---|---|---|---|
| Deployment | docker-compose, single YAML, sample upstream | Helm chart, hardened image, HA doc | M1 (A11) / M5 (E5, E6) |
| Security documentation | Threat model, data-flow diagram, data inventory (what is stored, redaction defaults), SBOM | + crypto/key-handling note, fail-mode table, pentest scope offer | M1 / M5 |
| Evidence samples | Sample journal + verifier + inventory report | Evidence pack, incident pack, access review, approval records | M2 (A17) / M5 |
| SIEM | JSON Lines + syslog/OTLP | Field dictionary, Splunk/Sentinel examples | M2 |
| SSO | Not needed (no UI) | Customer OIDC for approvers/admin; IdP token validation | M3–M4 |
| Exit plan (DORA Art. 28) | Apache-2.0, open formats, uninstall = restore URL | Same + export of rules | M1 |
| Support expectations | Best-effort, named engineer, 1-business-day response; no SLA; written statement that pilot is outside production | Defined severity levels; security fix SLA; disclosure policy | M1 / M5 |
| Contract position | No contract needed for OSS; if paid support is signed, the vendor becomes an ICT third-party provider for the register of information | Same | — |

Not needed for a pilot: SOC 2 report, multi-region HA, GUI admin console, 24×7 support.

---

## 7. Risks and open questions

| Risk | What to watch | Trigger to change plan |
|---|---|---|
| MCP clients bind their token to the server's URL, so pointing a client at the proxy may break login or the upstream's token check for OAuth-protected servers. Servers with a static API key are not affected | The test in A5 with Claude Code and VS Code | If it breaks: the proxy rewrites the server's protected-resource metadata, or first pilots are limited to API-key upstreams and the limit is stated |
| Clients that can't be pointed at a proxy (claude.ai connectors, ChatGPT, Copilot Studio with vendor-hosted connectors) | Which clients partners actually use | If >50% of partner agent traffic is SaaS-to-SaaS, the gateway must sit in front of the *upstream* (as a reverse proxy the vendor connects to); validate in G1 |
| stdio and local tools invisible to gateway | Share of local servers in A13 inventory | Pull G3 forward |
| Non-MCP agent traffic (direct REST, shell) | Partners' agent architectures | G4 (HTTP gateway) or accept the scope limit in writing |
| Latency/streaming | p99 overhead in A6 | >20 ms p99 → profile before adding features |
| Regulatory interpretation | ECB JST follow-up on 31 Oct action plans; MAS agentic consultation 2027; AI Act Annex III 2 Dec 2027 | Re-map evidence sheet; never claim compliance |
| Incumbent bundling. Microsoft's release notes list Entra Agent ID as GA, with Conditional Access for agents; a secondary source puts the Agent 365 licence at $15/user/month. Okta ships XAA. agentgateway joined the Agentic AI Foundation on 4 Jun 2026 as "the fourth hosted initiative under the Linux Foundation"; it is Apache-2.0, has 300+ contributors including Microsoft and Red Hat, and lists "external authorization" and "Declarative policy via CEL" among its controls | Whether they ship argument-level mandates, four-eyes, verifiable journals | If agentgateway adds argument-level authorization and signed logs, consider becoming its external PDP + evidence layer (via its ext-authz path) instead of a competing proxy |
| "Immutable audit log" commoditised (MintMCP, Bifrost, Obot, MCP Manager all *claim* it; vendor marketing, not independently verified) | Whether reviewers distinguish "immutable" from "independently verifiable" | If they don't, lead with mandates/four-eyes rather than evidence |
| Solo-founder execution | PR size, review backlog, discovery hours/week | Two consecutive weeks with no discovery calls → stop coding |
| Approval UX fails (clients time out, retries confuse users) | Partner feedback at M4 | Add MCP elicitation earlier |

Unresolved conflict to note: earlier notes date the CBUAE AI guidance 11 Feb 2026; the CBUAE press release and coverage date it 23 Feb 2026. Use 23 Feb.

---

## 8. One-page milestone summary

| Milestone | Modes | Demo | Evidence produced | AIMM level a customer can evidence | Gate to pass next |
|---|---|---|---|---|---|
| M1 Walking skeleton (wk 1–4) | A | Invoice agent through proxy; offline verify | Verified journal; inventory | Inputs to L1 (attribution, asserted) | One partner runs it |
| M2 Useful observe (wk 5–7) | A | Support agent over-privilege shown | Would-deny report, SIEM feed, signed checkpoints, evidence pack v0 | Inputs to L1/L2 | **G1**: ≥2 partners, ≥2 named operations |
| M3 Enforce (wk 8–11) | A+B | `export_customers` refused; kill switch; credential injected | Enforced decisions, kill-switch records, verified identities | L1; parts of L2/L3 | Two weeks without unexplained denials; **G2** |
| M4 Critical ops (wk 12–14) | B | €12.5k payment needs two approvers | Approval and four-eyes records, limits | L2; L3 except sender-constraint; L4 approval ingredients | Partner uses four-eyes on one op |
| M5 Pilot-grade (wk 15–17) | A+B | Incident pack and access review verified offline | Incident pack, access review, self-test results, change log | Same, now audit-packaged | **G3** for Mode C |
| MC Endpoint (wk 18–25) | C | Claude Code on managed Mac; replayed proof refused | Device-bound identity on every call; local stdio coverage | L3 sender-constraint; L4 key ingredient (hardware key) | Partner MDM rollout to a pilot group |
