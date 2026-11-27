# Deploying doorward

A checklist for running doorward in front of real tool servers. Each item
says what breaks without it.

## Before enforce mode

| Item | How | Without it |
|---|---|---|
| TLS | Terminate HTTPS in front of the gateway port; set `public_url` to the HTTPS URL | Tokens travel in clear; RFC 9728 metadata points at the wrong place |
| Identity provider | Register doorward as a resource (audience `public_url` + `/mcp/<server>`, RFC 8707); give each agent its own client; set `identity` | Grades stay `asserted`; enforce mode denies every call (`identity_not_verified`) |
| Upstream credential | Move the tool server's token from the agents to doorward (`credential_env`) | Agents keep a way around the gateway (T-2) |
| Network rule | Let only doorward reach the tool server | Same |
| Catalog | Confirm each server's operations, from a profile where one exists | Every operation is critical; wildcard grants open nothing |
| Grants | Sign a baseline before switching a server to enforce | Every call to it is refused |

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
- Several instances may share one database: appends take one advisory
  lock, and each instance re-reads patches every 2 s (`/healthz` shows
  the rule set version in force).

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

## Pages

- Without `DOORWARD_UI_PASSWORD` the pages listen only on loopback.
- With it, put them behind TLS too; they use HTTP Basic.

## Operations

| Signal | Meaning |
|---|---|
| `/healthz` 503 | The journal is not accepting appends: observe mode forwards and counts a gap, enforce mode refuses calls |
| `gap` records | Calls forwarded in observe mode while the journal was down |
| `outcome` `unknown` | The upstream did not answer completely |
| Patch records signed by a guardian key | Narrowing the guardian applied itself |

## Limits to know

- A patch takes effect on another instance within 2 s.
- Replay knows a call's object only if the object argument was confirmed
  when the call was recorded.
- Rules match exact agent, server, operation and object strings; there
  are no patterns besides `"*"`.
