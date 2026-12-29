# Fail modes

| ID | Failure | Observe | Enforce |
|---|---|---|---|
| F-1 | Journal append fails or exceeds 2 s | Forward; count a gap; write the `gap` record when an append succeeds again | Refuse `503`; do not forward. Refusals are answered as ever; up to 1024 records of them wait, tried again every second, `/healthz` 503 until written |
| F-2 | Body unreadable | Forward untouched; record `unreadable` | Refuse `400` |
| F-3 | Body over 4 MiB | Forward the read prefix and the rest of the stream unchanged; record `too_large` | Refuse `400` |
| F-4 | Token invalid, issuer configured | `401` | `401` |
| F-5 | JWKS unreachable | Tokens whose key is cached still verify; others are `401` | Same |
| F-6 | Upstream unreachable or times out | `502`; outcome `unknown` | Same; never retried |
| F-7 | Answer stream cut | Outcome `unknown` | Same |
| F-8 | Rule set cannot be loaded at start | Do not start | Do not start |
| F-9 | A `patch` record fails to verify when loaded | Do not start: the journal was changed | Same |
| F-10 | Arguments hold a number that is not exact | Forward; `withheld` | Refuse |
| F-11 | Guardian cannot reach the gateway | No proposals; nothing else changes | Same |
| F-12 | Model endpoint fails | Proposal without the explanation | Same |
| F-13 | The rule set cannot be refreshed (a patch record does not verify, the database is unreachable) | Forward; `/healthz` 503 | Refuse `503`, record `rules_stale`: a narrowing or revoking patch may be missing |
| F-21 | The server does not answer a lookup in 5 s, or not usably (catalog.md) | Forward; the record says `object_invalid` | Refuse |
| F-22 | The model does not answer in `checker.timeout`, or not usably (checker.md); while it is busy it is asked again until then | It is not asked | Refuse, reason `model_unavailable`; with `on_failure: "pass"` forward, and the record says `failed` |
| F-23 | Doorward is killed before the records of refusals are written | The same for requests without a valid token | Up to 1024 refusals are not on record, and nothing says so but the attempt id the agent was told. An orderly end writes them first |

Withdrawal, proposed with W-1 to W-6:

| ID | Failure | Observe | Enforce |
|---|---|---|---|
| F-14 | Journal append of a `stop` or `signal` record fails | Keep the record, retry every 2 s; `/healthz` 503 until written | Stop first, then the same |
| F-15 | The identity provider does not answer token checks or event polls | Forward | The last answer counts for 30 s, then new calls get `503`, reason `provider_unreachable`. Running requests continue |
| F-16 | The tool server does not take the cancel | None is sent | The connection is closed all the same; the record says `failed` |
| F-17 | The agent does not read its answer | Nothing changes | The stop and its record do not wait for the agent; its connection is dropped after 2 s |
| F-18 | Doorward ends after a stop and before its record is written | Nothing was stopped | The record is lost: the call has a decision and no outcome, which reads as unknown (I-6) |
| F-19 | The rule set cannot be refreshed (F-13) while requests run | They continue | They continue, and are checked at the next good refresh |
| F-20 | A database connection hangs | The refresh gives up after 2 s, closes the connections it uses and tries again at once | The same. After 3 s without an end the refresh counts as failed (F-13) |
