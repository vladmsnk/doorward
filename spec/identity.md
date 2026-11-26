# Identity

Who a call came from, and how that was proven. Packages
`internal/domain/identity` (claims and verification, pure) and
`internal/adapter/jwks` (fetching keys).

## Actor

| Field | From |
|---|---|
| `agent` | `act.sub` (RFC 8693) if present; else `client_id` (RFC 9068); else `azp` (OIDC) |
| `principal` | `sub`, when it differs from `agent` |
| `client` | MCP `clientInfo.name` of the session's `initialize`, when seen; else the `User-Agent` product |
| `grade` | `verified` when the token passed every check below; `asserted` when it was only read; `unknown` without a readable token |

An agent that cannot be determined is the empty string; rules never match
the empty agent except through `"*"`.

## Verification

Done when an issuer is configured. A JWT (RFC 7519) in `Authorization:
Bearer` passes when:

| Check | Refused when |
|---|---|
| Form | Not three base64url parts, header or payload not a JSON object, or a `crit` header (RFC 7515 4.1.11: no extension is understood) |
| `alg` | Not `RS256`, `PS256`, `ES256` or `EdDSA` (so `none` and `HS*` are refused) |
| `kid` | Missing, or not in the issuer's JWKS |
| Key type | Does not match `alg` |
| Signature | Does not verify |
| `iss` | Not the configured issuer exactly |
| `aud` | Does not contain the configured audience (RFC 8707: the gateway's resource URL) |
| `exp` | Missing, or not after now minus 60 s |
| `nbf`, `iat` | After now plus 60 s |

The checks are a pure function of the token, the key set and the time.

## Discovery (RFC 9728)

With an issuer configured, the gateway serves
`/.well-known/oauth-protected-resource` with `resource` (the audience),
`authorization_servers` (the issuer) and `bearer_methods_supported:
["header"]`, and answers a request without a valid token with `401` and
`WWW-Authenticate: Bearer resource_metadata="<url>"`, and `error="invalid_token"`
when a token was sent.

Without an issuer, tokens are only read (`asserted`), never refused.

## Tests

One negative test per row of the verification table; actor fixtures for
`act`, `client_id`, `azp` and a garbage token; the metadata document
against RFC 9728 section 3.
