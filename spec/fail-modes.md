# Fail modes

| ID | Failure | Observe | Enforce |
|---|---|---|---|
| F-1 | Journal append fails or exceeds 2 s | Forward; count a gap; write the `gap` record when an append succeeds again | Refuse `503`; do not forward |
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
