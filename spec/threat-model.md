# Threat model

## Assets

| Asset | Why |
|---|---|
| Upstream credentials | With them an agent goes around doorward |
| Journal integrity | It is the evidence |
| Human signing keys | They widen access |
| Guardian key | It narrows access, so it can cause outages |
| The rule set | It decides |

## Adversaries

| Adversary | Can |
|---|---|
| Manipulated agent | Send any request with its own token, at any rate, with any arguments |
| Malicious agent operator | Register agents, choose client names, shape what the journal shows |
| Insider with database access | Read and write the database directly |
| Network attacker | Replay or alter traffic it can reach |
| Compromised guardian | Propose and sign anything its key allows |

## Threats

| ID | Threat | Mitigation | Remaining |
|---|---|---|---|
| T-1 | Agent calls an operation it was not given | Default deny (R-1); enforce mode | None in enforce; in observe it only shows |
| T-2 | Agent goes around the gateway | Credential only at the gateway (enforce) | Agent keeps any other credential or network path the customer did not close |
| T-3 | Agent uses a permitted operation at harmful volume | Guardian `burst` proposal | Calls before the patch is signed get through |
| T-4 | Agent probes for openings | Guardian `probing` proposal; every denial recorded | Same window |
| T-5 | Forged identity | Token verification; enforce requires `verified` | Bearer tokens can be replayed until they expire |
| T-6 | Guardian widens access, or someone adds a key | R-7 in the checker and again for every patch read from the journal; patches verify only with keys of this instance's configuration, trust records grant nothing; `doorward-verify --keys` checks against the configured keys | Whoever can change the configuration |
| T-7 | Journal shaped to steer the guardian against another agent | R-9: only agents in the evidence; evidence must be authenticated, and verified when an issuer is configured; detectors ignore unauthenticated calls; expiry; human signs | Without an issuer, identities are asserted and anyone can claim any agent |
| T-8 | Rule changed in the database | Rule set rebuilt from `patch` records verified with configured keys, each key's classes, retirement and guardian limits checked again; version on every decision; verifier recomputes it; a patch is appended only if no other patch came first | Inserting a record that fails verification stops the rule set from refreshing: enforce mode then refuses calls (F-13) |
| T-9 | Journal edited or truncated | Hash chain; database refuses UPDATE, DELETE, TRUNCATE for doorward's role; verifier | An owner who drops the table and rewrites it all can only be caught by an earlier export |
| T-10 | Parser differential | Exact bytes forwarded; duplicate keys, also names equal under case folding, refused; case variants of protocol names refused; an object argument a folding upstream would read differently denies the call; bodies on GET and DELETE refused; batch refused; `Mcp-Method` and `Mcp-Name` must match the body | An upstream that reads requests by rules other than JSON's and case folding |
| T-11 | Server changes a tool's meaning | Digest in the confirmation; changed digest is `unconfirmed` (R-10) | A server whose behaviour changes without its description |
| T-12 | Model output steers decisions | Model writes only `note`; escaped | None |
| T-13 | Stored cross-site scripting in pages | Escaping (P-3); no argument values stored | None |
| T-14 | Credential leaks into records or logs | Never recorded; tests search records and logs | None |
