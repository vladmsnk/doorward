# Doorward

[![CI](https://github.com/vladmsnk/doorward/actions/workflows/ci.yml/badge.svg)](https://github.com/vladmsnk/doorward/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Doorward is a self-hosted gateway between AI agents and a company's tool
servers** (MCP over HTTP). People grant access with signed rules. The
gateway decides every call before it reaches the server and records it in
a hash-chained journal. A guardian reads the journal and proposes
temporary narrowing patches, which a deterministic checker validates and a
person signs.

Apache-2.0 · Go · PostgreSQL · **Status: MVP**, the four milestones of
[docs/ROADMAP.md](docs/ROADMAP.md) pass.

## How it works

```
agent ──► gateway ──────────────► tool server (Jenkins, …)
           │ 1 read the request      ▲
           │ 2 verify the token      │ forwarded only if allowed,
           │ 3 decide (no model)     │ with the gateway's credential
           │ 4 record, then answer ──┘
           ▼
        journal (hash chain) ◄── guardian reads it through the gateway
           ▲                         │ proposes a narrow patch
           │                         ▼
        patch record ◄── checker ◄── a person signs (Ed25519)
```

| Part | Does | Decides calls? |
|---|---|---|
| Gateway | Reads the MCP request, verifies the token with your identity provider, decides, records, forwards or refuses | Yes, deterministically |
| Rules | Agent × server × operation × object, allow or deny; what no rule allows is denied | They are the decision |
| Patches | The only way rules change: signed JWS, checked, recorded before they take effect | No |
| Catalog | Each server's operations with a risk tier a person confirmed; a changed tool description loses its confirmation | No |
| Guardian | Detects bursts, probing and critical attempts in the journal; proposes temporary denies | No: it may not widen, its patches expire, they name only agents in their evidence |
| Journal | Every call and every rule change, hash-chained, append-only | No |
| `doorward-verify` | Checks an export with no code shared with doorward | No |

The design follows OpenAI and Cisco's Shirudo, which lets agents write
kernel mitigations: the author of a rule is not trusted; a key, a
mechanical check and a measured record are. [docs/validation.md](docs/validation.md)
maps each part to the standards it follows and to Shirudo.

## Try it

Needs Docker and curl.

```sh
git clone https://github.com/vladmsnk/doorward && cd doorward
make demo
```

It starts PostgreSQL, a demo identity provider, a demo Jenkins MCP server
and doorward, has a person sign a catalog and grants, and runs the seven
checks of the MVP: expired token, agent without a grant, ungranted
operation, ungranted job, going around the gateway, a burst stopped by a
guardian patch that expires a minute later, and other work going on. It
ends with the journal verified by `doorward-verify`.

The pages are then at **http://127.0.0.1:8081** (user `doorward`,
password `demo`): overview, calls, catalog, rules, proposals, verify,
export.

## Use it

1. **Build.** `make build` writes `bin/doorward` and `bin/doorward-verify`,
   or use the image from the `Dockerfile`.
2. **Make your signing key**, on your machine:
   `doorward keygen --kid you --out you.jwk`. It prints the line to put
   under `keys`. The private key never goes to the server.
3. **Configure** `doorward.json`:

   ```json
   {
     "listen": ":8080",
     "ui_listen": "127.0.0.1:8081",
     "public_url": "https://doorward.example.com",
     "identity": {"issuer": "https://login.example.com", "jwks_url": "https://login.example.com/keys"},
     "servers": [{"name": "jenkins", "upstream": "https://jenkins.internal/mcp-server/mcp",
                  "credential_env": "JENKINS_TOKEN", "credential_prefix": "Bearer "}],
     "keys": [{"kid": "you", "role": "human", "classes": ["widen", "narrow", "observe", "revoke", "settings"], "public_key": "…"},
              {"kid": "guardian", "role": "guardian", "classes": ["observe"], "public_key": "…", "max_ttl": "1h"}],
     "proposal_ttl": "1h"
   }
   ```

   Set `DOORWARD_DATABASE_URL` (PostgreSQL 16), the credential variable,
   and `DOORWARD_UI_PASSWORD` if the pages listen beyond loopback.
4. **Run** `doorward serve --config doorward.json` and point each agent's
   MCP client at `https://doorward.example.com/mcp/jenkins`.
5. **Confirm the catalog.** Once an agent has listed the tools:
   `doorward catalog draft --server jenkins --profile profiles/jenkins.json > catalog.json`,
   review, `doorward patch sign --key you.jwk catalog.json | doorward patch submit`.
6. **Grant.** `doorward baseline draft --server jenkins` drafts a grant of
   what agents were seen using; edit, sign, submit.
7. **Enforce.** Sign a settings patch:
   `{"type":"doorward.patch.v1","class":"settings","issued":"…","modes":[{"server":"jenkins","mode":"enforce"}]}`.
8. **Run the guardian:** `doorward guardian --gateway https://doorward.example.com --token-env GUARDIAN_TOKEN`,
   after granting its agent the `doorward` server's four tools. That
   server is always in enforce mode, so the guardian needs a token from
   your identity provider. Its proposals appear on the proposals page.

[docs/deploy.md](docs/deploy.md) is the checklist for production: TLS,
database role, closing the direct path to the tool server, keys, backups.

## Commands

| Command | Does |
|---|---|
| `serve --config F` | The gateway, the pages and doorward's own tool server |
| `keygen --kid K --out F` | An Ed25519 signing key (JWK) and its trust line |
| `patch sign --key F [patch.json]` | Canonicalize, check and sign a patch |
| `patch submit --config F [patch.jws]` | Accept a signed patch |
| `patch propose / list / show` | Store, list and print proposals |
| `catalog draft --server S --profile P` | Draft catalog confirmations from a profile |
| `baseline draft --server S [--since 168h]` | Draft a grant from recorded use |
| `guardian --gateway URL …` | Propose patches from the journal |
| `verify --config F \| --file F`, `export --config F` | Check and export the journal |
| `doorward-verify export.jsonl` | The independent verifier |

## What doorward does not do

- It decides by rules, never by a model. The optional model only writes
  plain-words notes on guardian findings.
- It is not an identity provider: it verifies tokens of yours.
- It sees only calls that pass through it. Without the upstream
  credential and a network rule, an agent can go around it.
- It does not inspect what an allowed call carries, such as the code in
  a branch it builds.
- Observe mode passes the agent's own `Authorization` header upstream
  (I-10); enforce mode replaces it with the gateway's credential.

## Documentation

- [Roadmap](docs/ROADMAP.md): steps, milestones, what comes after the MVP
- [Specifications](spec/README.md): invariants, threat model, every format
- [Validation](docs/validation.md): each feature against its standard, Shirudo and its test
- [Deployment](docs/deploy.md): production checklist
- [Guardian skill](docs/guardian-skill.md): a coding agent as guardian
- [Architecture](docs/architecture.md), [Releases](docs/releases.md), [Contributing](CONTRIBUTING.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Every commit is signed off under the
[Developer Certificate of Origin](DCO).

Development is AI-assisted: much of the code is written with Claude Code.
Every commit is authored and signed off by a human maintainer, who answers
for it (see [CONTRIBUTING.md](CONTRIBUTING.md#ai-assisted-development)).

## License

[Apache License 2.0](LICENSE).
