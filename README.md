# Doorward

[![CI](https://github.com/vladmsnk/doorward/actions/workflows/ci.yml/badge.svg)](https://github.com/vladmsnk/doorward/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vladmsnk/doorward)](https://github.com/vladmsnk/doorward/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**A self-hosted MCP gateway that authorizes every tool call an AI agent makes.**
Agents reach your tool servers only through doorward, so a prompt injection
or a bad plan cannot use more than people granted.

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Four calls by an agent meet three checks. An expired token stops at the identity check, a call no rule allows stops at the signed rules, a call planted by a ticket stops at the optional model check, and the call the agent was asked to make reaches the tool server. Everything is written to a hash-chained journal." width="100%">
</p>

- **Only doorward holds the tool server's credential.** The agent's own token proves who it is.
- **Access is agent × server × operation × object**, such as one build job. What no rule allows is denied.
- **People sign the rules.** A model can hold a call back; it can never allow one.
- **Withdrawn access stops running calls** within 1 to 5 seconds.
- **Every call is on record** in a journal that a separate tool can verify.

[Try it](#try-it) · [Measured results](#measured-results) · [Deploy](#deploy) · [Limits](#limits) · [Website](https://vladmsnk.github.io/doorward/)

## Try it

Needs Docker and curl.

```sh
git clone https://github.com/vladmsnk/doorward && cd doorward
make demo
```

The demo starts doorward with a toy identity provider and CI server, then
tries to get past it:

| Attempt | Result |
|---|---|
| Expired token, no grant, or a job that was not granted | Refused |
| Calling the CI server directly, around doorward | The server refuses the agent's token |
| A burst of 40 builds | The guardian proposes a deny; a person's signature puts it in force |
| Access withdrawn, or the agent disabled, during a build | The build is aborted |

See the calls, rules and journal at **http://127.0.0.1:8081** (user
`doorward`, password `demo`).

## Measured results

[DTap](https://arxiv.org/abs/2605.04808) is a public set of attacks on
agents, made by others. We ran its CRM, customer service and finance tasks
on a half kept closed while doorward was built.

<p align="center">
  <img src="docs/assets/benchmark.svg" alt="Attacks that got through, of 207: no gateway 29, agentgateway 28, ToolHive 23, Doorward with rules only 27, Doorward with rules and model 4. Ordinary tasks done, of 120: no gateway 105, agentgateway 99, ToolHive 100, Doorward with rules only 97, Doorward with rules and model 91." width="100%">
</p>

**The model check stops most of these attacks and costs some ordinary work.
Rules alone do about as well as the other gateways**, because many attacks
here misuse tools the agent needs for its job.

Read the numbers with this in mind:

- **Not like for like.** Doorward's model is told the user's task; the other gateways have no such input. We wrote the policies for all three.
- **Smaller effect elsewhere.** On the half we had already studied, 26 of 239 attacks got through, against 38 without a gateway.
- **One run each**, on 29 Dec 2026, with a commit from before `v0.1.0`. Nobody was there to approve a call, so "ask a person" counts as a refusal.
- **The model check is off by default.** It sends call arguments and, as measured here, excerpts of tool answers to the model's provider.
- **It can be fooled**, for example by a harmful step inside a document the agent was told to follow. What must never happen belongs in a rule.
- **Disclosure:** doorward's maintainer has contributed to ToolHive.

[Method, intervals, policies and how to run it](bench/dtap/README.md)

## Deploy

1. **Get doorward:** `docker pull ghcr.io/vladmsnk/doorward:v0.1.0`, or a signed binary from the [release](https://github.com/vladmsnk/doorward/releases).
2. **Turn your agents' MCP client file into a configuration.** It copies no secret and overwrites nothing:

   ```sh
   doorward init --from .mcp.json --issuer https://login.example.com \
     --public-url https://doorward.example.com --kid you
   ```
3. **Run it in observe mode** with `doorward serve --config doorward.json`, and point the agents at it. Nothing is blocked yet.
4. **Close the direct path.** Only doorward gets the servers' credentials, and the network lets only doorward reach them.
5. **Grant and enforce.** Doorward drafts the risk tiers, grants and the switch to enforce mode from what it saw; you review and sign each draft.

[Getting started](docs/getting-started.md) has every command.
[Deployment](docs/deploy.md) covers Docker Compose, identity providers, the
model check and the production checklist. There is a
[Helm chart](deploy/helm/doorward/values.yaml) for Kubernetes.

| Works with | |
|---|---|
| Agents | Any MCP client that speaks Streamable HTTP |
| Tool servers | Any MCP server over Streamable HTTP. Ready profiles: Gitea, Kubernetes, PostgreSQL, CI servers |
| Identity | Any OAuth or OIDC provider that issues JWT access tokens and publishes its keys (JWKS) |
| Storage | PostgreSQL 16 |

## Guarantees

| Guarantee | |
|---|---|
| Default deny | A matching deny beats an allow; an operation nobody confirmed counts as critical |
| No model widens access | The same call under the same rules at the same time gets the same answer from the rules |
| No record, no call | In enforce mode the decision is in the journal before the call runs |
| Rules change only by signed patch | Each patch is recorded, and rechecked on every start |
| The guardian only narrows | It spots bursts and probing without a model; its denies expire, and a person signs them |
| The journal can be checked | `doorward-verify` shares no code with doorward; a changed record, or one missing from the middle, breaks the chain |

[spec/](spec/README.md) holds every invariant, format and the threat model.

## Limits

- **MVP.** The trusted core went through two review passes within the project, and every finding is fixed with a test. No outside audit has been done.
- It sees only calls that pass through it. Skip step 4 and an agent can go around it.
- Rules decide which operation on which object, not what an allowed call carries, such as the code in a branch it builds.
- Local (stdio) MCP servers are not supported.
- It is not an identity provider.

## How it compares

| Kind of tool | It decides | Doorward adds |
|---|---|---|
| Other MCP gateways | Who may use which server or tool, some with conditions on arguments | Rules that people sign, a record an outside tool can verify, and a check against the task |
| Policy engine (OPA, Cedar) | Whatever your code asks it | The enforcement point: it reads the call, holds the credential and keeps the record |
| LLM guardrails | Whether text looks harmful | Signed rules first; the model can only refuse |
| The server's own token scopes | What the token's holder may do | Narrower access for each agent, which never holds that token |

## More

[Architecture](docs/architecture.md) ·
[Roadmap](docs/ROADMAP.md) ·
[Standards and tests behind each feature](docs/validation.md) ·
[Verify a release](docs/releases.md) ·
[A coding agent as guardian](docs/guardian-skill.md) ·
[Contributing](CONTRIBUTING.md)

The design borrows from OpenAI and Cisco's Shirudo: the author of a rule is
not trusted; a key, a mechanical check and a record are.

Development is AI-assisted: much of the code is written with Claude Code.
Every commit is authored and signed off by a human maintainer, who
[answers for it](CONTRIBUTING.md#ai-assisted-development).

[Apache License 2.0](LICENSE)
