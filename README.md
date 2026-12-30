# Doorward

[![CI](https://github.com/vladmsnk/doorward/actions/workflows/ci.yml/badge.svg)](https://github.com/vladmsnk/doorward/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Doorward is an open-source, self-hosted MCP gateway that authorizes
every tool call an AI agent makes.** Agents reach your tool servers
(your CI, GitLab, any MCP server) only through doorward. Each call is
checked against rules that people signed, recorded in a tamper-evident
journal, and only then forwarded.

Self-hosted · Go · PostgreSQL · Apache-2.0 · **Status: MVP**

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Agents call tool servers through doorward, which reads the request, verifies the token, decides by signed rules and records the call before forwarding it. A guardian proposes temporary denies that a checker validates and a person signs." width="100%">
</p>

## Why AI agents need an access gateway

An agent with a token can do whatever that token allows, whether it was
asked to or not. A prompt injection, a bad plan or a runaway loop turns
that into builds started, branches pushed and jobs deleted.

doorward puts a deterministic decision in front of every call:

| Without doorward | With doorward |
|---|---|
| The agent holds the service's credential | Only doorward holds it; the agent's own token proves who it is |
| Access is whatever the token allows | Access is agent × server × operation × object, granted in signed rules |
| Nobody sees what agents did | Every call is in a hash-chained journal an outside tool can verify |
| Stopping a misbehaving agent means revoking its token | A guardian proposes a temporary deny; a person signs it in seconds |

## How doorward handles one tool call

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant D as doorward
    participant I as Identity provider
    participant J as Journal
    participant S as Tool server
    A->>D: tools/call triggerBuild {job: "run-tests"}<br/>Authorization: Bearer token
    D->>I: keys (JWKS, cached)
    D->>D: verify token → agent "deploy-bot"
    D->>D: decide: rules × catalog tier × object
    D->>J: decision record (before the call runs)
    alt allowed
        D->>S: same bytes, doorward's credential
        S-->>D: result
        D->>J: outcome record
        D-->>A: result
    else denied
        D-->>A: refusal, recorded just after
    end
```

The rules decide, and no model can widen them: the same call under the same
rules at the same time always gets the same answer from them. Where you
turn it on, a model looks at calls the rules allow and can only refuse one
or ask for a person ([spec/checker.md](spec/checker.md)).

## How access is granted

Rules change only through **patches**: small signed JSON documents that
are checked, recorded, and then take effect.

| Step | Who | What |
|---|---|---|
| 1. Catalog | A person | Confirms each operation's risk tier (`read`, `write`, `critical`) and what its calls act on. A shipped profile drafts it: Gitea, Kubernetes, PostgreSQL and CI servers |
| 2. Grant | A person | Grants a ready role of the profile on named objects (`doorward grant draft --role`), or lets `doorward baseline draft` turn observed use into a draft; review, sign, submit |
| Or both for a server without a profile | A model drafts, a person signs | `doorward adapt` reads the server's tool list and your access policy in plain words, drafts tiers, objects and rules, and tries them on example calls ([spec/adapt.md](spec/adapt.md)) |
| 3. Enforce | A person | Switches a server from observe to enforce mode |
| 4. React | Guardian, then a person | The guardian spots bursts, probing and critical attempts, proposes a deny that expires; a person signs it |
| 5. Withdraw | A person, or the identity provider | New calls are refused and running ones stopped; each stop is a record with its cause and time |

What no rule allows is denied, a deny beats an allow, and an operation
nobody confirmed counts as critical.

## When access is withdrawn

On a server in enforce mode doorward stops the work that lost its right:
it closes the connection to the tool server, sends the cancel message of
MCP versions that need one, tells the agent, and writes a `stop` record.

| Withdrawn by | Running calls stopped within |
|---|---|
| A signed patch, on the instance that accepted it | 1 s |
| A signed patch, on every other instance | 3 s |
| The identity provider: session ended, account disabled or deleted, token revoked | 5 s |

- `doorward patch withdraw --agent NAME` drafts one patch for every server, ready to sign.
- `doorward withdrawal RECORD` and the Withdrawals page report who, when, what stopped and how fast, what went on, and what has no end on record.
- A token, grant or guardian patch that merely expires stops nothing that is running.
- A tool server may ignore the closed connection and the cancel, and finish the work. The record says what doorward did, not what the server did.

## Guarantees

| | Guarantee | Enforced by |
|---|---|---|
| R-1, R-2 | Default deny; a matching deny wins | Rule engine, property tests |
| R-3, R-4 | A model never widens: it can only hold back a call the rules allow, and what it drafts counts once a person signs it. The rules are deterministic | Signature of `policy.Decide`, tests over every verdict |
| R-5 | The decision is recorded before the call runs; in enforce mode, no record means no call. A refusal is answered first and recorded just after | Gateway tests with a failing journal |
| R-6 | Rules change only through a recorded, signed patch | Rule set rebuilt and rechecked from the journal on every start |
| R-7, R-8, R-9 | The guardian never widens access; its patches expire and name only agents in their evidence | Checker, rechecked on replay and by the verifier |
| W-1 to W-6 (proposed) | Withdrawn access stops running work within a stated time, and only that work; every stop is recorded with its cause | Withdrawal tests, `doorward-verify` |
| I-7 | The journal is hash-chained; `doorward-verify`, which shares no code with doorward, checks an export | Independent module `verify/` |

All invariants, formats and the threat model are in [spec/](spec/README.md).

## Try it

Needs Docker and curl.

```sh
git clone https://github.com/vladmsnk/doorward && cd doorward
make demo
```

It starts PostgreSQL, a demo identity provider, a demo CI server
and doorward, then runs nine checks:

| # | Attempt | Result |
|---|---|---|
| 1 | An expired token | `401` |
| 2 | An agent without a grant on the server | Refused |
| 3 | An operation not granted (create pipeline) | Refused |
| 4 | A job not granted (`deploy-prod`) | Refused |
| 5 | Calling the CI server directly, around doorward | The server refuses the agent's token |
| 6 | A burst of 40 builds | The guardian proposes a deny; once signed it stops the next build, and it expires a minute later |
| 7 | Other agents' normal work during all this | Goes on |
| 8 | A signed withdrawal during a 20 s build | The build is aborted at the CI server; the agent's answer names the record |
| 9 | The identity provider disables an agent during a build | The same; its token, not yet expired, is refused |

It ends with the journal checked by `doorward-verify`. The pages are at
**http://127.0.0.1:8081** (user `doorward`, password `demo`): calls,
what is running, withdrawals, catalog, rules, proposals, verification,
export.

## Deploy

1. **Build.** `make build` writes `bin/doorward` and `bin/doorward-verify`; or use the `Dockerfile`. For one machine there is a [Docker Compose file](docs/deploy.md#docker-compose), for Kubernetes a [Helm chart](deploy/helm/doorward/values.yaml).
2. **Start from what agents use now.** Give `init` their MCP client file (`.mcp.json`, `mcp.json`) and your identity provider:

   ```sh
   doorward init --from .mcp.json --issuer https://login.example.com \
     --public-url https://doorward.example.com --kid you
   ```

   | It writes | For |
   |---|---|
   | `doorward.json` | The server: every HTTP server of the file, the provider's keys, your public key |
   | `doorward.env` | The server: the names of the secrets, to fill in |
   | `clients.json` | The agents, in place of their file: doorward's addresses, no credentials |
   | `you.jwk` | You: the signing key. It never goes to the server |

   It overwrites nothing, copies no secret, and lists what it left as it is, such as local (stdio) servers.
3. **Check** `doorward.json`:

   ```json
   {
     "listen": ":8080",
     "public_url": "https://doorward.example.com",
     "identity": {"issuer": "https://login.example.com", "jwks_url": "https://login.example.com/keys"},
     "servers": [{"name": "ci", "upstream": "https://ci.internal/mcp",
                  "credential_env": "CI_TOKEN", "credential_prefix": "Bearer "}],
     "keys": [{"kid": "you", "role": "human", "classes": ["widen", "narrow", "observe", "revoke", "settings"], "public_key": "…"},
              {"kid": "guardian", "role": "guardian", "classes": ["observe"], "public_key": "…", "max_ttl": "1h"}]
   }
   ```

   To act on what the identity provider withdraws, add
   `identity.events` and `identity.introspection`
   ([docs/deploy.md](docs/deploy.md#withdrawals-at-the-identity-provider)).
   Set `DOORWARD_DATABASE_URL` (PostgreSQL 16), the credential variable,
   and `DOORWARD_UI_PASSWORD` if the pages listen beyond loopback.
   Then try it: `doorward check --config doorward.json --token-file agent.token`
   says what is missing, and which agent a token stands for.
4. **Run** `doorward serve --config doorward.json` and point each agent's
   MCP client at `https://doorward.example.com/mcp/ci`.
5. **Close the direct path.** Only doorward gets the server's credential, and the network lets only doorward reach the server.
6. **Grant, then enforce.** Each draft goes to a file; review it, then sign and submit it:

   ```sh
   doorward catalog draft  --config doorward.json --server ci > catalog.json   # add --profile profiles/ci.json where a profile exists
   doorward baseline draft --config doorward.json --server ci > grant.json     # what agents were seen using, or:
   doorward grant draft    --config doorward.json --agent deploy-bot --server ci --op getJobs > grant.json
   doorward enforce draft  --config doorward.json --server ci > enforce.json   # says which recorded calls would be refused

   doorward patch sign --key you.jwk catalog.json | doorward patch submit --config doorward.json
   ```
7. **Optionally run the guardian:** `doorward guardian --gateway https://doorward.example.com --token-env GUARDIAN_TOKEN`,
   after granting its agent the four tools of doorward's own `doorward` server.

[docs/deploy.md](docs/deploy.md) is the production checklist: TLS, database
role, network, keys and their retirement, backups.

## Commands

| Command | Does |
|---|---|
| `init --from FILE --issuer URL --public-url URL --kid K [--dir D]` | Writes a configuration for the servers agents use now |
| `serve --config F` | Gateway, pages and doorward's own tool server |
| `check --config F [--server S] [--token-env V \| --token-file F]` | Tries the database, the identity provider and every server, and explains a token. Changes nothing |
| `keygen --kid K --out F` | An Ed25519 signing key and its config line |
| `patch sign --key F [patch.json]` | Canonicalize, check and sign a patch |
| `patch submit --config F [patch.jws]` | Accept a signed patch |
| `patch withdraw --config F --agent NAME [--server S]` | Draft one patch that takes all access of an agent away |
| `withdrawal --config F [RECORD]` | List withdrawals, or report one: who, when, what stopped and how fast, what went on |
| `patch propose / list / show` | Store, list and print proposals |
| `catalog draft --config F --server S [--profile P]` | Draft catalog confirmations from a reviewed profile, or from the server's own hints |
| `baseline draft --config F --server S [--since 168h]` | Draft a grant from recorded use |
| `grant draft --config F --agent A --server S --op O [--object X] [--expires-in D]` | Draft a grant |
| `enforce draft --config F --server S [--since 168h]` | Draft the switch to enforce mode, and list the recorded calls it would refuse |
| `guardian --gateway URL …` | Propose patches from the journal |
| `verify --config F \| --file F`, `export --config F` | Check and export the journal |
| `doorward-verify [--keys doorward.json] export.jsonl` | The independent verifier |

## What doorward does not do

- It is not an identity provider: it verifies the tokens yours issues (OIDC, JWKS).
- It sees only calls that pass through it. Without the credential and network rule of step 5, an agent can go around it.
- It decides which operation on which object, not what an allowed call carries, such as the code in a branch it builds.
- In observe mode the agent's own `Authorization` header reaches the server (I-10); enforce mode replaces it with doorward's credential. `observe_with_credential` on a server does so in observe mode too: agents then need no token of the server, and can do all that credential can until the server enforces.

## How it compares

| Kind of tool | What it decides | What doorward does instead |
|---|---|---|
| An MCP gateway that signs users in and routes | Who may connect to which server or tool | Decides each call by agent, server, operation and object, such as one build job |
| A policy engine (OPA, Cedar) | Whatever your code asks it, by policies you write | Is also the enforcement point: it reads the MCP request, holds the server's credential and records the call. Rule semantics are Cedar's: default deny, a deny wins |
| LLM guardrails | Whether a prompt or an answer looks harmful, judged by a model | Signed rules decide first, the same way every time. A model may look afterwards, and only to refuse |
| The tool server's own token scopes | Everything the token allows, for whoever holds it | Keeps the token away from agents and narrows it per agent |

## Questions

### Which MCP clients and servers work with doorward?

Any MCP client that speaks Streamable HTTP, in front of any MCP server
reachable over Streamable HTTP. Doorward reads the MCP revisions
2025-06-18, 2025-11-25 and 2026-07-28. A reviewed service profile can
draft the risk tiers of a server's operations; a server without one works
once a person confirms them.

### Which identity providers work with doorward?

Any OAuth or OIDC provider that issues JWT access tokens and publishes its
keys as a JWKS. Doorward verifies RS256, PS256, ES256 and EdDSA
signatures, requires a separate audience per tool server (RFC 8707) and
publishes protected resource metadata (RFC 9728), so a client finds the
provider by itself.

### Does the guardian use an LLM?

No. The guardian finds bursts, probing and critical attempts with built-in
deterministic detectors. A model is optional and only words the
explanation a person reads; the checker validates a proposal with or
without it, and a person signs it.

### Is doorward ready for production?

Doorward is an MVP: all 25 roadmap steps are done and `make demo` proves
them from a clean checkout, but no release is tagged yet. The trusted core
went through two review passes on 26 Nov 2026 and every finding is fixed
with a test; no outside audit has been done.

## Design

doorward follows OpenAI and Cisco's Shirudo, which lets agents write kernel
mitigations that load only when signed. The author of a rule is not
trusted; a key, a mechanical check and a measured record are.
[docs/validation.md](docs/validation.md) maps every feature to the
standard it follows (MCP, RFC 8785, RFC 7515/8037, RFC 8707, RFC 8693,
RFC 9728), to the Shirudo pattern it borrows, and to its tests.

| Document | Contents |
|---|---|
| [Website](https://vladmsnk.github.io/doorward/) | Guides: limiting an agent's tool access, auditing tool calls, stopping a runaway agent, MCP authorization |
| [Roadmap](docs/ROADMAP.md) | Steps, milestones, what comes after the MVP |
| [Specifications](spec/README.md) | Invariants, threat model, every format |
| [Architecture](docs/architecture.md) | Layers and packages |
| [Validation](docs/validation.md) | Standards, Shirudo mapping, independent reviews |
| [Deployment](docs/deploy.md) | Production checklist |
| [Guardian skill](docs/guardian-skill.md) | A coding agent as guardian |
| [Releases](docs/releases.md) | Signed binaries and how to verify them |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Every commit is signed off under
the [Developer Certificate of Origin](DCO).

Development is AI-assisted: much of the code is written with Claude Code.
Every commit is authored and signed off by a human maintainer, who answers
for it (see [CONTRIBUTING.md](CONTRIBUTING.md#ai-assisted-development)).

## License

[Apache License 2.0](LICENSE).
