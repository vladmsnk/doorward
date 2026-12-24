# Audit pages

Server-rendered pages on their own listener. Package
`internal/adapter/webui`.

## Access

HTTP Basic, one password from `DOORWARD_UI_PASSWORD`. Without a password
the pages are served only on a loopback address; on any other address
doorward does not start. Every form is `POST` with a per-process token
and a same-origin check.

## Pages

| Page | Shows |
|---|---|
| Overview | Agents, the servers and operations they call, counts, denied and would-be-denied counts |
| Calls | Decisions, newest first, with the outcome |
| Record | One record in full, with its hash |
| Running now (proposed) | The requests this instance is forwarding, oldest first: agent, server, operation, object, since when. Another instance's are on its own page |
| Withdrawals (proposed) | Every patch and event that stopped a request, newest first; one opens as a report: who withdrew, when, what stopped and how fast, what those agents had finished in the hour before, what would have stopped |
| Catalog | Observed operations per server, tier, confirmed or not |
| Rules | Patches in force: class, signer, expiry, rules; revoked and expired ones apart |
| Proposals | Pending proposals with their check codes, replay and self-test, the canonical payload and the command to sign it, and a form to submit a signed JWS |
| Verify | The chain checked from the first record |
| Export | The journal as one record per line |

Strings from agents, servers and models are escaped (P-3). Argument
values never appear: a record holds none.
