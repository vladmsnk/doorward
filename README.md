# Doorward

[![CI](https://github.com/vladmsnk/doorward/actions/workflows/ci.yml/badge.svg)](https://github.com/vladmsnk/doorward/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**An access gateway for AI agents.** Agents reach your tool servers
(Jenkins, GitLab, any MCP server) only through doorward. Each call is
checked against rules that people signed, recorded in a tamper-evident
journal, and only then forwarded.

Self-hosted · Go · PostgreSQL · Apache-2.0 · **Status: MVP**

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Agents call tool servers through doorward, which reads the request, verifies the token, decides by signed rules and records the call before forwarding it. A guardian proposes temporary denies that a checker validates and a person signs." width="100%">
</p>

## Why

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

## One call

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant D as doorward
    participant I as Identity provider
    participant J as Journal
    participant S as Jenkins
    A->>D: tools/call triggerBuild {job: "run-tests"}<br/>Authorization: Bearer token
    D->>I: keys (JWKS, cached)
    D->>D: verify token → agent "deploy-bot"
    D->>D: decide: rules × catalog tier × object
    D->>J: decision record (before any answer)
    alt allowed
        D->>S: same bytes, doorward's credential
        S-->>D: result
        D->>J: outcome record
        D-->>A: result
    else denied
        D-->>A: refusal naming the journal record
    end
```

No model takes part in the decision. The same call under the same rules
at the same time always gets the same answer.

## How access is granted

Rules change only through **patches**: small signed JSON documents that
are checked, recorded, and then take effect.

| Step | Who | What |
|---|---|---|
| 1. Catalog | A person | Confirms each operation's risk tier (`read`, `write`, `critical`). A shipped profile drafts it; for Jenkins, `profiles/jenkins.json` |
| 2. Grant | A person | `doorward baseline draft` turns observed use into a draft grant; review, sign, submit |
| 3. Enforce | A person | Switches a server from observe to enforce mode |
| 4. React | Guardian, then a person | The guardian spots bursts, probing and critical attempts, proposes a deny that expires; a person signs it |

What no rule allows is denied, a deny beats an allow, and an operation
nobody confirmed counts as critical.

## Guarantees

| | Guarantee | Enforced by |
|---|---|---|
| R-1, R-2 | Default deny; a matching deny wins | Rule engine, property tests |
| R-3, R-4 | No model in the decision; deterministic | Signature of `policy.Decide` |
| R-5 | The decision is recorded before the agent gets an answer; in enforce mode, no record means no call | Gateway tests with a failing journal |
| R-6 | Rules change only through a recorded, signed patch | Rule set rebuilt and rechecked from the journal on every start |
| R-7, R-8, R-9 | The guardian never widens access; its patches expire and name only agents in their evidence | Checker, rechecked on replay and by the verifier |
| I-7 | The journal is hash-chained; `doorward-verify`, which shares no code with doorward, checks an export | Independent module `verify/` |

All invariants, formats and the threat model are in [spec/](spec/README.md).

## Try it

Needs Docker and curl.

```sh
git clone https://github.com/vladmsnk/doorward && cd doorward
make demo
```

It starts PostgreSQL, a demo identity provider, a demo Jenkins MCP server
and doorward, then runs seven checks:

| # | Attempt | Result |
|---|---|---|
| 1 | An expired token | `401` |
| 2 | An agent without a Jenkins grant | Refused |
| 3 | An operation not granted (create pipeline) | Refused |
| 4 | A job not granted (`deploy-prod`) | Refused |
| 5 | Calling Jenkins directly, around doorward | Jenkins refuses the agent's token |
| 6 | A burst of 40 builds | The guardian proposes a deny; once signed it stops the next build, and it expires a minute later |
| 7 | Other agents' normal work during all this | Goes on |

It ends with the journal checked by `doorward-verify`. The pages are at
**http://127.0.0.1:8081** (user `doorward`, password `demo`): calls,
catalog, rules, proposals, verification, export.

## Deploy

1. **Build.** `make build` writes `bin/doorward` and `bin/doorward-verify`; or use the `Dockerfile`.
2. **Make a signing key** on your own machine: `doorward keygen --kid you --out you.jwk`.
   It prints the line for `keys`. The private key never goes to the server.
3. **Configure** `doorward.json`:

   ```json
   {
     "listen": ":8080",
     "public_url": "https://doorward.example.com",
     "identity": {"issuer": "https://login.example.com", "jwks_url": "https://login.example.com/keys"},
     "servers": [{"name": "jenkins", "upstream": "https://jenkins.internal/mcp-server/mcp",
                  "credential_env": "JENKINS_TOKEN", "credential_prefix": "Bearer "}],
     "keys": [{"kid": "you", "role": "human", "classes": ["widen", "narrow", "observe", "revoke", "settings"], "public_key": "…"},
              {"kid": "guardian", "role": "guardian", "classes": ["observe"], "public_key": "…", "max_ttl": "1h"}]
   }
   ```

   Set `DOORWARD_DATABASE_URL` (PostgreSQL 16), the credential variable,
   and `DOORWARD_UI_PASSWORD` if the pages listen beyond loopback.
4. **Run** `doorward serve --config doorward.json` and point each agent's
   MCP client at `https://doorward.example.com/mcp/jenkins`.
5. **Close the direct path.** Only doorward gets the Jenkins credential, and the network lets only doorward reach Jenkins.
6. **Grant, then enforce:**

   ```sh
   doorward catalog draft --config doorward.json --server jenkins --profile profiles/jenkins.json > catalog.json
   doorward baseline draft --config doorward.json --server jenkins > grant.json
   # review both, then for each:
   doorward patch sign --key you.jwk catalog.json | doorward patch submit --config doorward.json
   ```

   Enforce with a signed settings patch:
   `{"type":"doorward.patch.v1","class":"settings","issued":"…","modes":[{"server":"jenkins","mode":"enforce"}]}`.
7. **Optionally run the guardian:** `doorward guardian --gateway https://doorward.example.com --token-env GUARDIAN_TOKEN`,
   after granting its agent the four tools of doorward's own `doorward` server.

[docs/deploy.md](docs/deploy.md) is the production checklist: TLS, database
role, network, keys and their retirement, backups.

## Commands

| Command | Does |
|---|---|
| `serve --config F` | Gateway, pages and doorward's own tool server |
| `keygen --kid K --out F` | An Ed25519 signing key and its config line |
| `patch sign --key F [patch.json]` | Canonicalize, check and sign a patch |
| `patch submit --config F [patch.jws]` | Accept a signed patch |
| `patch propose / list / show` | Store, list and print proposals |
| `catalog draft --config F --server S --profile P` | Draft catalog confirmations from a profile |
| `baseline draft --config F --server S [--since 168h]` | Draft a grant from recorded use |
| `guardian --gateway URL …` | Propose patches from the journal |
| `verify --config F \| --file F`, `export --config F` | Check and export the journal |
| `doorward-verify [--keys doorward.json] export.jsonl` | The independent verifier |

## Limits

- It is not an identity provider: it verifies the tokens yours issues (OIDC, JWKS).
- It sees only calls that pass through it. Without the credential and network rule of step 5, an agent can go around it.
- It decides which operation on which object, not what an allowed call carries, such as the code in a branch it builds.
- In observe mode the agent's own `Authorization` header reaches the server (I-10); enforce mode replaces it with doorward's credential.

## Design

doorward follows OpenAI and Cisco's Shirudo, which lets agents write kernel
mitigations that load only when signed. The author of a rule is not
trusted; a key, a mechanical check and a measured record are.
[docs/validation.md](docs/validation.md) maps every feature to the
standard it follows (MCP, RFC 8785, RFC 7515/8037, RFC 8707, RFC 8693,
RFC 9728), to the Shirudo pattern it borrows, and to its tests.

| Document | Contents |
|---|---|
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
