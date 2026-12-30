# Getting started

From an agent's MCP client file to a gateway that enforces. You need
PostgreSQL 16 and an identity provider that issues JWT access tokens.

## Steps

1. **Get doorward.** The image `ghcr.io/vladmsnk/doorward:v0.1.0`, a binary from the [release](https://github.com/vladmsnk/doorward/releases/tag/v0.1.0) ([how to verify it](releases.md)), or `make build`. For one machine there is a [Docker Compose file](deploy.md#docker-compose), for Kubernetes a [Helm chart](../deploy/helm/doorward/values.yaml).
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
   ([docs/deploy.md](deploy.md#withdrawals-at-the-identity-provider)).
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

Before production, go through the [checklist](deploy.md): TLS, database role,
network, keys, backups.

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
| `grant draft --config F --agent A --server S --profile P --role R --object X` | Draft a grant of a role that a reviewed profile names |
| `adapt --config F --server S --policy policy.md --dir OUT` | Have a model draft a new server's tiers and rules from a policy in plain words ([spec/adapt.md](../spec/adapt.md)) |
| `approve draft --config F --seq N` | Draft the approval of a call the model check held back |
| `enforce draft --config F --server S [--since 168h]` | Draft the switch to enforce mode, and list the recorded calls it would refuse |
| `guardian --gateway URL …` | Propose patches from the journal |
| `verify --config F \| --file F`, `export --config F` | Check and export the journal |
| `doorward-verify [--keys doorward.json] export.jsonl` | The independent verifier |
