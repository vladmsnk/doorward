# Invariants

The one promise of the product, taken apart so that each piece can be
tested and cited:

> Every agent call that passes through the layer is attributed, evaluated
> by a deterministic, versioned rule set, and appended to a hash-chained
> journal before the call's outcome is returned to the agent. In enforce
> mode a call that cannot be recorded is not executed. The journal is the
> evidence; everything else is a view of it.

Words in *italics* are defined in the [glossary](glossary.md).

## Accepted

| ID | Invariant | Source |
|---|---|---|
| I-1 | **Attributed.** Every recorded *call* names its *agent*, *principal*, *on-behalf-of* and *device* as far as they are known, with the *identity grade* that says how they were proven. What is not known is recorded as unknown, never inferred. | Roadmap §1, §4.4 |
| I-2 | **Deterministic.** A decision depends only on the request, the *rule set* and the read-only snapshot the rule set names. The same request under the same *rule set version* gets the same decision, and the version is stamped on the record. Model output is never an input. | Roadmap §1, §4.3 |
| I-3 | **Recorded first.** The *decision record* of a call is committed to the *journal* before the call is forwarded, and so before any outcome reaches the agent. Several records may share one transaction; none counts as written before its commit. | Roadmap §1, §4.2; decision 1 |
| I-4 | **Closed when enforcing.** In *enforce mode* a call whose decision record cannot be committed is not forwarded. | Roadmap §1, §4.5 |
| I-5 | **No silent loss when observing.** In *observe mode* such a call is forwarded, and the loss is recorded as a *gap* as soon as the journal accepts records again. | Roadmap §4.5 |
| I-6 | **Decided is not executed.** The decision and the outcome of a call are separate records. A decision to forward with no *outcome record* means the outcome is unknown, never that the call did not run. | Roadmap §4.2 |
| I-7 | **Chained and verifiable.** Each record's hash covers its content and the hash of the record before it, and `seq` is dense from 0. The chain can be verified offline, from an export alone, by a *verifier* that shares no code with doorward. | Roadmap §1, §4.2 |
| I-8 | **Same bytes.** The request body sent upstream is byte for byte the body received. Doorward decides on a parsed copy and never forwards a re-encoding. | Roadmap §2, §4.6 |
| I-9 | **Unreadable messages.** A message doorward cannot read unambiguously is, in observe mode, forwarded untouched and recorded as unread; in enforce mode it is refused. | Decision 2 |
| I-10 | **Credentials.** A credential that passes through doorward is never written to a record or a log. In Mode A the agent's `Authorization` header reaches the upstream unchanged. | Decision 3 |
| I-11 | **Arguments redacted.** A record holds a *redacted view* of a call's arguments and a hash of their *canonical form*. Full values are stored only for a tool where that was switched on. | Roadmap §4.2 |
| I-12 | **Versioned records.** Every record carries `schema_version`. Within a major version a change only adds. The verifier accepts every earlier version. | Roadmap §4.2 |

## The three decisions of 2026-11-10

1. **Journal writes.** The invariant is "committed before the call is
   forwarded". Records that arrive together may be committed in one
   transaction. The roadmap's "one transaction per record" (A3) is read
   as this.
2. **Parsing per mode.** A malformed or ambiguous message is forwarded
   untouched and recorded as unread in observe mode, and refused in
   enforce mode.
3. **Credentials in Mode A.** The agent's `Authorization` header passes to
   the upstream unchanged and is never written to a record or a log, with
   a test for that from A5 on.

## Proposed

Not in the roadmap. Each needs the maintainer's yes before code relies on
it.

| ID | Invariant | Why |
|---|---|---|
| P-1 | **Exact canonical form.** Two sets of arguments with the same canonical hash have the same values, numbers included. A number the canonical form cannot hold exactly makes the arguments non-canonical: no hash is recorded for them, and in enforce mode the call is refused. | RFC 8785 writes numbers as IEEE 754 doubles, so `12345678901234567890` and `12345678901234567891` would get one hash. An approval bound to that hash (B8) would then cover a different account number or amount on retry. See [record.md](record.md#canonical-form). |
| P-2 | **Configured upstreams only.** Doorward forwards only to upstreams named in its configuration. Nothing in a request can choose or change the destination. | Otherwise the proxy is an open relay into the firm's network. |
| P-3 | **Strings are data.** A string an agent or an upstream controls (a tool name, a client name, an error text) is never interpreted: it is escaped in every report and never becomes part of a query, a path or a log format. | The inventory report (A9) renders such strings as HTML for a reviewer. |
