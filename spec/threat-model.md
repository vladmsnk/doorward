# Threat model

## Assets

| Asset | Why |
|---|---|
| Upstream credentials | With them an agent goes around doorward |
| Journal integrity | It is the evidence |
| Human signing keys | They widen access |
| Guardian key | It narrows access, so it can cause outages |
| The rule set | It decides |
| The event stream and the introspection credential | They stop work and refuse calls |

## Adversaries

| Adversary | Can |
|---|---|
| Manipulated agent | Send any request with its own token, at any rate, with any arguments |
| Malicious agent operator | Register agents, choose client names, shape what the journal shows |
| Insider with database access | Read and write the database directly |
| Network attacker | Replay or alter traffic it can reach |
| Compromised guardian | Propose and sign anything its key allows |
| Holder of a stolen token | Call as the agent until the token expires or is revoked |

## Threats

| ID | Threat | Mitigation | Remaining |
|---|---|---|---|
| T-1 | Agent calls an operation it was not given | Default deny (R-1); enforce mode | None in enforce; in observe it only shows |
| T-2a (proposed) | An agent uses doorward's credential on a server that is only observed (I-10a) | Off by default; only verified tokens for that server; every call recorded | Until enforce mode, everything the credential can do. Give doorward a credential no wider than the agents had |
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
| T-12 | Model output steers decisions | A verdict can only hold back a call the rules allow (R-3); drafts are unsigned; texts are escaped | A misled model lets through what the rules allow, or refuses work. `on_failure: "pass"` lets calls through when the model is down |
| T-13 | Stored cross-site scripting in pages | Escaping (P-3); no argument values stored | None |
| T-14 | Credential leaks into records or logs | Never recorded; tests search records and logs | None |
| T-15 | Work goes on after access is withdrawn: a long call, or one that slips between the decision and forwarding | Running requests are decided again on every rule change and event, tracked before they are forwarded (W-1) | The tool server may ignore the closed connection and the cancel |
| T-16 | A forged, misaddressed or replayed security event stops legitimate work | Fetched only from the configured provider; signature, type, issuer, audience and shape checked; each `jti` counts once (W-6) | Whoever holds the provider's signing key |
| T-17 | A stopped agent fetches the rest of the answer with `Last-Event-ID` | A `GET` belongs to the request whose event it names; refused when that was stopped, ended when it is stopped | Through another instance, or after a restart, where the request is not known; an answer older than an hour; the tool server decides |
| T-18 | A stop leaves no trace: the journal is down, or the agent stalls its connection | The record is kept and retried, `/healthz` answers 503, and nothing waits for the agent (W-4) | Killing the process before the record is written (F-18) |
| T-19 | Calls with a revoked token are used as evidence against the agent that owned it | `token_revoked` counts like `unauthenticated`: never evidence (R-9) | None |
| T-20 | An event token passes for an access token, or the reverse | Event tokens need `typ` `secevent+jwt` and no `exp`; access tokens need `exp`; audiences differ | None |
| T-21 | An agent shakes its running call off: it leaves thousands of calls unanswered, sends another request with the same `id`, or sends very long ids | Past a limit of its own its next call is refused, none is forgotten; an `id` that runs in the session is refused; ids are kept as hashes | Such an agent locks itself out until its calls end, an hour at most, and with it every worker of the same agent for the same person; in observe mode requests past the limit are not followed |
| T-22 | An agent delays a withdrawal by work: a flood of calls, or thousands of tokens to ask the provider about | Patches, events and stop records have their own database connections; tokens are asked about in turns by agent and person (W-3) | An agent that serves thousands of people at once and a slow provider: past the limit in withdrawal.md the log says so |
| T-23 | One user of a shared agent gets another's calls stopped, refused or answered, or has its own running call taken for answered with the ids of another | Event ids, limits and refusals go by session, or by agent and person; only an event of the same session counts as the answer | Two clients of one person, on a server without sessions, that use the same ids |
| T-24 | An allowed call that is not what the agent was asked to do | The model check, told the task by the agent's program (checker.md) | The model can be wrong or talked round, with `checker.answers` also by a text the agent read; a program under an attacker's control names any task |
| T-25 | An agent names an object so that the rules see another one than the server | A call is refused unless every part reads exactly as described (catalog.md); lookups ask the server itself and only through operations confirmed as `read` | A second way to name the object that nobody described; an object moved between the answer and the call |
| T-26 | A server lies in its tool descriptions to a drafting model | A person signs; a tier below the server's own hints is shown as a doubt; only tools marked read-only are called while drafting | A person who signs without reading |
| T-27 | An allowed question brings back what the agent may not read: linked issues, search hits | Answers a confirmation describes are held to the same rules and withheld whole (R-12) | Operations nobody described; foreign data quoted inside a text; that something was withheld |
