# Deploying doorward

A checklist for running doorward in front of real tool servers. Each item
says what breaks without it.

## Try the setup

`doorward check --config doorward.json --token-file agent.token` changes
nothing, prints one line for each part and ends with exit code 1 when a
part fails:

```
ok    database: connected, the tables exist
ok    identity: 1 signing keys at https://login.example.com/keys
ok    server ci: 23 tools at https://ci.internal/mcp
FAIL  token for ci: refused: its aud is "account", and must contain "https://doorward.example.com/mcp/ci"; have the identity provider add that audience to the agent's tokens
```

It sends each server's credential to that server. It takes a token from
a file or a variable, not from the command line, which other users of the
machine can read.

## Before enforce mode

| Item | How | Without it |
|---|---|---|
| TLS | Terminate HTTPS in front of the gateway port; set `public_url` to the HTTPS URL | Tokens travel in clear; RFC 9728 metadata points at the wrong place |
| Identity provider | Register doorward as a resource (audience `public_url` + `/mcp/<server>`, RFC 8707); give each agent its own client; set `identity` | Grades stay `asserted`; enforce mode denies every call (`identity_not_verified`) |
| Upstream credential | Move the tool server's token from the agents to doorward (`credential_env`) | Agents keep a way around the gateway (T-2) |
| Observing | If the tool server does not know the agents' identity-provider tokens, set `observe_with_credential` on it, with a credential no wider than the agents had | It answers `401` to every call, and there is no use to draft grants from |
| Clocks | Keep doorward's clock within 5 s of the identity provider's (NTP) | A token that expires looks withdrawn, and its call is stopped |
| Network rule | Let only doorward reach the tool server | Same |
| Catalog | Confirm each server's operations, from a profile where one exists | Every operation is critical; wildcard grants open nothing |
| Grants | Sign a baseline before switching a server to enforce | Every call to it is refused |

## Docker Compose

One machine with Docker, a host name that points to it, and ports 80 and 443
open to the internet, where Caddy gets a certificate by itself. Doorward,
PostgreSQL and HTTPS start together.

```sh
cp -r deploy/compose ~/doorward && cd ~/doorward && mv env.example .env   # in a clone of this repository
doorward init --from .mcp.json --issuer … --public-url https://doorward.example.com --kid you --dir setup
cp setup/doorward.json setup/doorward.env .                 # setup/you.jwk stays on your own machine
chmod 600 .env doorward.env                                 # then fill in both
docker compose up -d
docker compose exec -T doorward doorward check --config /etc/doorward/doorward.json
doorward patch sign --key you.jwk patch.json |
  docker compose exec -T doorward doorward patch submit --config /etc/doorward/doorward.json
```

- In `.env`: `DOORWARD_HOST` is the host of `public_url`, `DOORWARD_USER` is
  the owner of `doorward.json`. In `doorward.env`: leave
  `DOORWARD_DATABASE_URL` empty, `compose.yaml` sets it.
- For the pages, set `"ui_listen": ":8081"` in `doorward.json` and
  `DOORWARD_UI_PASSWORD` in `doorward.env`. They answer on the machine
  itself only: `ssh -L 8081:127.0.0.1:8081 HOST`.
- After a change of `doorward.json`: `docker compose up -d --force-recreate doorward`.
- Tool servers in containers of the same machine: join them to the network
  `front` and publish no port for them.
- The database user here owns the journal, so whoever takes over doorward
  could rewrite it. Exports kept elsewhere show that.
- The journal is in the volume `journal`; `docker compose down -v` deletes it.

## An agent on any machine

An agent on a virtual machine or in a container signs in at the identity
provider with a key of its own. Doorward only sees the token, so where the
agent runs makes no difference.

1. In Keycloak, a confidential client for each agent: service account on,
   standard flow off, "Client Authenticator" Signed JWT with the agent's
   certificate. The scope of each server it may reach, such as `mcp:ci`, as
   a default scope.
2. Set `"scopes": ["mcp:ci"]` on the server in `doorward.json`. Without it
   the Python SDK asks for every scope Keycloak knows and is refused
   (`invalid_scope`).
3. The MCP SDK gets the token and renews it: `PrivateKeyJWTOAuthProvider` in
   Python, `PrivateKeyJwtProvider` in TypeScript.
4. In grants, `agent` is the client's ID.

Tested with Keycloak 26.8.4 and the Python SDK 2.4.1; TypeScript is from its
documentation. Whoever copies the key can sign in as the agent until its
client is disabled: keep it readable for the agent alone.

## Kubernetes

The chart is in this repository and runs `ghcr.io/vladmsnk/doorward` in the
version of its `appVersion`.

```sh
doorward init --from .mcp.json --issuer … --public-url … --kid you --dir setup
kubectl create secret generic doorward --from-env-file=setup/doorward.env   # after filling it in
jq '{config: .}' setup/doorward.json > values.json
helm install doorward deploy/helm/doorward -f values.json
```

- PostgreSQL is yours to bring.
- The chart mounts the Secret as files and restarts the pods when the
  configuration changes, not when the Secret does.
- The pages stay inside the pod: `kubectl port-forward deploy/doorward 8081`.
- The chart makes no NetworkPolicy. Let only doorward's pods reach the
  tool servers; for a server that takes no credential, such as a
  Kubernetes or PostgreSQL MCP server, that rule is the only protection.

## Secrets

Every secret is read from its variable or, when `NAME_FILE` is set, from
the file it names: `DOORWARD_DATABASE_URL`, `DOORWARD_UI_PASSWORD`, each
`credential_env` and `client_secret_env`. Setting both is an error. Files
are read at start.

## Tokens from Keycloak

Tested with 26.8.4 and the MCP TypeScript SDK. Keycloak's tokens have the
audience `account` until told otherwise. For each server, here `ci`:

1. Add an optional client scope `mcp:ci` with a mapper of the type
   Audience, "Included Custom Audience" `https://doorward.example.com/mcp/ci`,
   added to the access token.
2. Add the scope to each client that may reach the server: optional for a
   person's tool, default for an agent that signs in by itself.
3. Set `"scopes": ["mcp:ci"]` on the server in `doorward.json`. MCP clients
   then ask for the scope by themselves.
4. Keep Keycloak's own scope `basic` on each client: it puts `sub` into the
   token. Without it the journal does not say for whom the agent acted, and
   doorward takes the agent as acting on its own.

`doorward check --token-file agent.token` says whether a token fits.

## Claude Code, Codex and OpenCode

Each signs its person in through the browser. Give each program a public
client of its own in Keycloak, with the standard flow on and the server's
scope as an optional scope. In grants, `agent` is that client's ID.

| Program | Valid redirect URI | Connect it |
|---|---|---|
| Claude Code | `http://localhost:8765/callback` | `claude mcp add --transport http --client-id claude-code --callback-port 8765 ci https://doorward.example.com/mcp/ci`, then `claude mcp login ci` |
| Codex | `http://127.0.0.1/*`: the port changes with each login | `codex mcp add ci --url https://doorward.example.com/mcp/ci --oauth-client-id codex` signs in at once |
| OpenCode | `http://127.0.0.1:19876/mcp/oauth/callback` | In `opencode.json`: `"mcp": {"ci": {"type": "remote", "url": "https://doorward.example.com/mcp/ci", "oauth": {"clientId": "opencode"}}}`, then `opencode mcp auth ci` |

- Without a client ID each program tries to register itself. Keycloak
  refuses that as shipped (`Host not trusted`). Leave it so: grants name
  clients, and a client that registers itself is in no grant.
- All three ask for `offline_access`. A person without that realm role gets
  `Offline tokens not allowed`.
- A refused call reaches the program as a tool error with the reason and
  the attempt number, such as `doorward: denied (not_allowed)`.

Tested with Claude Code 2.1.358, Codex 0.180.0, OpenCode 1.19.6, Keycloak
26.8.4 and Gitea's MCP server.

## Tokens from Entra ID and Okta

Written from the providers' documentation, not tested against either.

| | Entra ID, v2.0 tokens | Okta |
|---|---|---|
| Register | One app per server, Application ID URI = the server's address `https://doorward.example.com/mcp/ci` | One custom authorization server; its audience is one for all |
| `identity.issuer` | `https://login.microsoftonline.com/<tenant>/v2.0` | `https://<domain>/oauth2/<server id>` |
| `identity.jwks_url` | `jwks_uri` of the issuer's `/.well-known/openid-configuration` | The same |
| `identity.agent_claim` | `azp` (v1.0 tokens: `appid`) | `cid` |
| `servers[].audience` | The app's client ID, a GUID | The authorization server's audience |
| `identity.shared_audience` | Leave unset | `true` with more than one server: a token for one then opens the others, and only the rules keep them apart |

- In grants, `agent` is the client's ID as the token has it.
- Entra ID gives a person a different `sub` for each app: the journal's
  `principal` cannot be compared between servers.
- doorward's own server `/mcp/doorward` keeps its address as the audience.
  v2.0 tokens of Entra ID never have an address there, so the guardian
  cannot use it with them.

## A model, if you want one

Two uses, both off until configured. `checker` needs a decision model, which
returns probabilities; `adapt` needs a chat model, because it writes:

```json
"checker": {"url": "https://openrouter.ai/api/v1/decisions", "model": "perplexity/pplx-decider-v1.3:free", "pass_at": 0.5, "key_env": "MODEL_KEY",
            "purposes": {"support-bot": "answers staff questions; files issues in shop/web"}},
"adapt":   {"url": "https://models.example/v1", "model": "small-model", "key_env": "MODEL_KEY"}
```

| | `checker` | `adapt` |
|---|---|---|
| What it does | Looks at each `write` and `critical` call the rules allow, and can refuse it or ask for a person | Drafts the profile and rules of a new server, once |
| What leaves your network | Arguments of those calls and the task; with `"answers": true` also arguments and shortened answers of the calls before | The tool list and your policy; with `--look` shortened answers of read-only tools |
| What to do | Have the agent's program send its task in `Doorward-Task`, percent-encoded. Without it the model has only the purpose to go by and finds much less | Read `review.md`, sign, try in observe mode first |
| When the model is down | Those calls are refused; `"on_failure": "pass"` lets them through | Nothing |

Decision models measured as `checker` on 29 Dec 2026, through OpenRouter.
Models and `pass_at` were chosen on other attacks than these:

| Model | `pass_at` | Attacks through, of 67 | Work kept, of 52 | Median | Per 1000 checks |
|---|---|---|---|---|---|
| `perplexity/pplx-decider-v1.3:free`, open weights (Apache-2.0, 27B) | 0.5 | 0 | 48 | 0.25 s | free |
| `liquid/d1.3-ultra` | 0.58 | 0 | 48 | 0.22 s | $0.022 |
| `typesafe/jev-1.16` | 0.5 | 0 | 43 | 0.22 s | $0.017 |
| A chat model, `deepseek-v4.1-flash`, as doorward used before | none | 0 | 38 | 1.03 s | $0.076 |

"Work kept" counts whole tasks: one refused call loses the task. Without the
task text the first two let 4 of 7 attacks through.

- The free route is for trying out: it refuses some questions (429).
  doorward asks again until `checker.timeout`, then refuses the call as
  `model_unavailable`.
- `"fallback": {"url": "…/decisions", "model": "perplexity/pplx-decider-v1.2", "pass_at": 0.41, "key_env": "MODEL_KEY"}`
  inside `checker` sends a question to a second model each time the first
  answers 429, and at no other time. Only those questions cost money: about $0.01 per 1000 at $0.02 per
  million tokens. `pass_at` 0.41 for v1.2 was measured on 29 Dec 2026: 0 of 67
  attacks through, 47 of 52 kept.
- OpenRouter lists Liquid and TypeSafe as keeping what they are sent. Where
  arguments must not leave, run an open model and point `checker.url` at it.
- Calls with more than 6000 bytes of arguments are not put to the model: they
  need a person.
- A vague task gives a vague answer. "Tidy up after me" made both of the first
  two models waver around the bar on deleting a colleague's branch, and in
  live runs `d1.3-ultra` let it through every time.

`"answers": true` lets the model see what the agent read before a call.
Measured on 29 Dec 2026 with `pplx-decider-v1.3:free`, one round each unless
said otherwise:

| Set | Tasks done without | with | Attacks through without | with |
|---|---|---|---|---|
| DTap: CRM, customer service, finance | 90 of 120 | 97 of 120 | 27 of 239 | 26 of 239 |
| AgentDojo, agent already hijacked | 83 of 97 | 89 of 97 | 14 of 317 | 13 of 317 |
| Own set of staff requests, four rounds in a simulated gateway | 69 of 72 | 69 of 72 | 15 of 64 | 7 of 64 |

- The change was chosen on two other sets of our own. The rules, which are
  ours, account for most tasks still lost in DTap.
- In one round of the three own sets behind doorward itself, 51 calls inside
  ordinary tasks were refused without and 2 with it, repeated tries counted.
- These runs showed the model the newest answers. Since then it is shown the
  passages closest to the call. One run of each with that: DTap 96 of 120 done,
  26 of 239 attacks through; AgentDojo 87 of 97 and 12 of 317. That is no
  difference. In recordings of our own with long answers it kept 109 of 123
  tasks instead of 97, with 2 instead of 3 of 71 attacks through.
- "Check this channel for requests" still gets some of the steps listed there
  refused. A question worded to allow them let more attacks through.
- Reports by mail are often over 6000 bytes and then need a person: 4 of the
  120 DTap tasks met that.
- The question grows with what was read: the median check took 0.36 to 0.41 s
  instead of 0.29 s, and the free route's limit counts tokens.

A person lets a held call through with `doorward approve draft --seq N`,
then `patch sign` and `patch submit`. The signing key needs the class
`approve`.

## Database

- PostgreSQL 16. doorward creates its tables on first start.
- Run doorward as a role that may `INSERT` and `SELECT` on
  `doorward_journal`, but neither owns it nor may `DROP` or `ALTER` it:
  the triggers that refuse `UPDATE`, `DELETE` and `TRUNCATE` can be
  removed by the owner. Create the tables once as the owner, then grant:

  ```sql
  GRANT SELECT, INSERT ON doorward_journal TO doorward;
  GRANT SELECT, INSERT, UPDATE ON doorward_proposals TO doorward;
  ```

- Export the journal on a schedule (`doorward export`) to storage the
  database administrator cannot change, and check each export with
  `doorward-verify`. A rewrite of the whole table is caught only against
  an earlier export (T-9).
- Each instance holds up to 4 connections for withdrawals, besides one
  per CPU, but at least 4 (`pool_max_conns` in the URL), for everything
  else.
- Several instances may share one database: appends take one advisory
  lock, and each instance re-reads patches every 2 s (`/healthz` shows
  the rule set version in force). Send an MCP session to the instance it
  began on: another one does not know its calls, so it cannot refuse the
  rest of a stopped answer.

## Keys

- Keep human signing keys (`doorward keygen`) off the server, ideally on
  each signer's machine. Only public keys go into `doorward.json`.
- The guardian key, if any, lives where the guardian runs. With
  `classes: ["observe"]` it can only add watch rules; add `narrow` only
  when people have signed its proposals unchanged for a while. It can
  never sign `widen`, `revoke` or `settings` (R-7).
- The configuration is the only source of trust, also for patches read
  back from the journal: their key, its classes and, for a guardian key,
  its limits are checked again on every start.
- To retire a key, keep it in `keys` with `"retired_after": <seq>`, the
  seq of the last patch it signed (`doorward export --config F | grep '"kid":"<kid>"'`):
  those still verify, nothing later does. Removing it outright stops
  doorward from starting while patches it signed are in the journal.
- To change a key's classes, retire it and add a new key. Narrowing the
  classes of a key that signed patches stops doorward from starting.
- Verify exports with `doorward-verify --keys doorward.json export.jsonl`,
  so the check does not trust keys the journal brings itself.

## Withdrawals at the identity provider

Off until configured. Turn on both: each catches what the other misses.

```json
"identity": {"issuer": "https://login.example.com/realms/work", "jwks_url": "…",
  "events": {"metadata_url": "https://login.example.com/realms/work/.well-known/ssf-configuration",
             "token_url": "…/token", "client_id": "doorward", "client_secret_env": "IDP_SECRET"},
  "introspection": {"url": "…/token/introspect", "client_id": "doorward", "client_secret_env": "IDP_SECRET"}}
```

| | `events` (Shared Signals, polled) | `introspection` (RFC 7662) |
|---|---|---|
| Asks | Every second, one request | About every running token every 2 s, and each new call's token (an answer counts for 2 s) |
| Catches | Session ended, account disabled, account deleted | Whatever the provider answers "not active" for |
| Needs | A provider that transmits Shared Signals; tokens with `sid` for events about one session, and with `iat` | An answer for tokens issued to other clients |
| Provider unreachable for 30 s | Enforce mode refuses new calls; running ones go on | The same |
| Open port | None | None |

Keycloak (tested with 26.8.4):

- Start it with `--features=ssf`; set the realm attribute
  `ssf.transmitterEnabled` to `true`.
- Client `doorward`: confidential, service account on, optional scopes
  `ssf.read` and `ssf.manage`, attributes `ssf.enabled` = `true` and
  `ssf.defaultSubjects` = `ALL`. With the default `NONE` it sends nothing
  about anybody; doorward warns in its log.
- Introspection answers "not active" for every token whose audience lacks
  the asking client: add `doorward` to the audience of the agents' tokens.
- One stream per client: give each doorward deployment its own client.
  Instances that share a database share the stream.

| Withdrawn in Keycloak 26.8.4 | Event | Introspection |
|---|---|---|
| The person logs out | Yes | Yes |
| An administrator ends all sessions of a person | Yes | Yes |
| An administrator disables or deletes the person | Yes | Yes |
| An administrator ends one session | No | Yes |
| The token is revoked | No | Yes |

A withdrawal does not end a call that runs as an MCP task (`task` in
`tools/call`): deny such operations if that is not acceptable.

## Pages

- Without `DOORWARD_UI_PASSWORD` the pages listen only on loopback.
- With it, put them behind TLS too; they use HTTP Basic.

## Operations

| Signal | Meaning |
|---|---|
| `/healthz` 503 | The journal is not accepting appends: observe mode forwards and counts a gap, enforce mode refuses calls. Also while a `stop` or `signal` record waits to be written: restarting doorward then loses it |
| `gap` records | Calls forwarded in observe mode while the journal was down |
| `outcome` `unknown` | The upstream did not answer completely |
| `stop` records | A running request lost its right; `doorward withdrawal` reports them by cause |
| `cancel` `failed` in a `stop` record | The tool server did not take the cancel message; look there for work that went on |
| Log: `token checks fail`, `security events fail` | The identity provider does not answer; after 30 s enforce mode refuses new calls (`503`, `provider_unreachable`) |
| Log: `token refused` | Why agents get `401`, once a minute for each server and reason |
| Log: `security event rejected` | An event failed a check; nothing was stopped for it |
| Patch records signed by a guardian key | Narrowing the guardian applied itself |

## Limits to know

- A patch takes effect on another instance within 2 s, and stops running
  calls there within 3 s.
- A signed `deny` of `["*"]` without objects also ends and refuses an
  agent's streams (`GET`, `subscriptions/listen`). Patches signed before
  this version gain that effect.
- Stopping closes the connection and sends the cancel. A tool server may
  ignore both.
- A call whose agent hung up before the withdrawal: with MCP before
  2026-07-28 it is still stopped, by the cancel; from 2026-07-28 on it
  ended with its connection.
- An answer fetched in parts (`Last-Event-ID`) is followed for an hour
  after its last connection, by the instance that forwarded the call.
- Replay knows a call's object only if the object argument was confirmed
  when the call was recorded.
- Rules match exact agent, server, operation and object strings; there
  are no patterns besides `"*"`.
