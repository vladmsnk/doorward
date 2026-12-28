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

## Tokens of providers that name things otherwise (proposed, not built)

The verification above fits a provider that puts any URL in `aud` and
names the client `client_id` or `azp`. Two do not:

| Provider | `aud` | Client |
|---|---|---|
| Entra ID, v2.0 tokens | Always the client ID (a GUID) of the registered API | `azp` |
| Entra ID, v1.0 tokens | The client ID or the resource URI | `appid` |
| Okta | The audience set on the authorization server | `cid` |

Two settings, both unset by default, and then nothing changes:

| Setting | Effect | Refused at start |
|---|---|---|
| `servers[].audience` | `aud` must contain this exact string, in place of the resource URL. The `resource` in the metadata stays the URL: a client compares it with the address it called | Empty; two servers with the same audience, unless `identity.shared_audience` is `true` |
| `identity.agent_claim` | The agent is this claim and no other. One of `client_id`, `azp`, `appid`, `cid`, `sub` | Any other name |

- With `agent_claim`, a token without that claim is refused: a fallback
  would let a token choose which claim names the agent. `act.sub` is not
  read.
- `sub` is for providers whose subject is the workload, such as Kubernetes
  service accounts. For tokens of people it would make every person an
  agent.
- A shared audience lets a token meant for one server be used at another.
  Rules still decide by server.

| Question for the maintainer | Proposed |
|---|---|
| May servers share an audience at all? Okta has one per authorization server | Only with the explicit setting |
| Should `act.sub` still win when `agent_claim` is set? | No |

## Withdrawn tokens (proposed)

Off until configured. Both only refuse or stop; a token must still pass
every check above (W-6).

| Check | New call | Running request |
|---|---|---|
| Token introspection (RFC 7662): the provider is asked whether the token is active, an answer counts for 2 s | Not active: `401`, reason `token_revoked` | Asked every 2 s until 5 s before the token's `exp`; not active: stopped |
| Security events (below) | Covered by an event: `401`, reason `token_revoked` | Stopped |

"Not active" may also mean that the provider does not answer this client
about this token; Keycloak wants the client in the token's audience.
While the provider has called every token inactive, or does not answer,
doorward says so in its log. A question that fails for one token changes
nothing for the others.

After `exp` an inactive answer no longer says whether access was
withdrawn, so a running request is not asked about any more. The 5 s
allow for clocks and for the answer's way: with a clock more than 5 s
behind the provider's, an expiry looks like a withdrawal.

An answer that did not arrive changes nothing for running requests. For
new calls the last answer counts for 30 s (F-15).

## Security events (proposed)

A Shared Signals receiver that polls (RFC 8936), so doorward needs no
open port. It reads the transmitter's metadata, uses the event stream its
client has or creates one, and asks every second. Credentials are sent to
the configured addresses and to the metadata's host only.

An event is a signed token (RFC 8417). It is refused when:

| Check | Refused when |
|---|---|
| Form, `alg`, `kid`, key type, signature | As above, with the same configured keys |
| `typ` | Not `secevent+jwt` (or the same with `application/` in front) |
| `iss` | Not the configured issuer exactly |
| `aud` | Does not contain an audience the transmitter gave our event stream, also after its settings were read again |
| `iat`, `jti` | Missing, `jti` longer than 512 bytes, or `iat` after now plus 60 s |
| `exp`, `sub` | Present: a token of another kind |
| `events` | Not exactly one |
| Subject | `sub_id` names neither a session (`opaque`) nor a person of this issuer (`iss_sub`), or has a member the transmitter calls critical and doorward does not know |
| Repeated | The `jti` was accepted before |

A refused event stops nothing. It is logged, reported to the transmitter
(one signed with an unknown `kid` only 2 min after the provider's keys
could be read, so that a key change loses none), and not written to the journal, which holds nothing an
unproven sender chose. Event types other than these are acknowledged and ignored:

| Event | Covers |
|---|---|
| CAEP `session-revoked` naming a session | Every token whose `sid` is that session |
| CAEP `session-revoked` naming only a person, or a person and the session `ALL` | That person's tokens issued at or before the event |
| RISC `account-disabled`, `account-purged` | That person's tokens issued at or before the event |

`ALL` is what Keycloak 26.8 sends when an administrator ends every
session of a person. A token without `sid` belongs to no session doorward
can name, so an event about a session does not cover it.

The time of an event is its `event_timestamp` if that is not after `iat`,
else `iat`. A token issued later is not affected. With events configured,
a token without `iat` is refused: doorward could not tell whether an
event covers it.

An event takes effect at once, also when the journal can be neither read
nor written. All events of a poll take effect before the first record is
written, and the next poll does not wait more than 1 s for the records.
Then the event is written as a `signal` record, and it is acknowledged
only after that. Every instance reads the `signal` records: all of them
before it serves its first request, new ones every second, also while the
provider does not answer. So one instance that polls is enough and a
restart forgets nothing.

## Discovery (RFC 9728)

With an issuer configured, the gateway serves
`/.well-known/oauth-protected-resource` with `resource` (the audience),
`authorization_servers` (the issuer) and `bearer_methods_supported:
["header"]`, and answers a request without a valid token with `401` and
`WWW-Authenticate: Bearer resource_metadata="<url>"`, and `error="invalid_token"`
when a token was sent.

A server's configured `scopes` are published as `scopes_supported` and as
`scope` in the `401` (RFC 6750 section 3): an MCP client asks the
provider for them. A provider that ignores the `resource` parameter
(RFC 8707), as Keycloak does unless told otherwise, can put the server's
audience behind such a scope. Scopes are never checked in a token: the
audience decides whom it is for, and rules decide what it may do.

Without an issuer, tokens are only read (`asserted`), never refused.

## Tests

One negative test per row of the verification table; actor fixtures for
`act`, `client_id`, `azp` and a garbage token; the metadata document
against RFC 9728 section 3. One negative test per row of the event table;
a token whose `events` is an object, as an event token's is, refused as an
access token.
