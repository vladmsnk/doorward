# Validation

Each feature against the standard it follows, the Shirudo pattern it
borrows, and the test that checks it. "Checked against" names the source
the behaviour was compared with during development; RFC texts were not
reachable from the build environment, so where a reference implementation
or schema exists it was used instead.

## Standards

| Feature | Standard | Checked against | Test |
|---|---|---|---|
| Canonical JSON | RFC 8785 (JCS) | The six test files of the RFC 8785 reference implementation (cyberphone/json-canonicalization); 10,165 number vectors printed by Node.js `String(number)` | `canonical` `TestRFC8785Vectors`, `TestES6Numbers`, `FuzzTransform` |
| Exact numbers | doorward P-1, stricter than RFC 8785 | Decimal comparison of input and canonical text | `canonical` `TestRefused`, `TestExactForms` |
| MCP messages | MCP 2025-06-18, 2025-11-25, 2026-07-28 (Streamable HTTP, JSON-RPC 2.0) | The `schema.ts` of each version in modelcontextprotocol/modelcontextprotocol: client methods, notifications, results; batch removed in 2025-06-18 | `message` tests, `FuzzRead` |
| Header mirroring | MCP 2026-07-28 `Mcp-Method`, `Mcp-Name`, `=?base64?…?=` | The 2026-07-28 Streamable HTTP transport text: servers must reject a mismatch | `message` `TestHeaderMismatch` |
| SSE answers | MCP Streamable HTTP, HTML server-sent events | Multi-line `data:` events, CRLF | `message` `TestAnswer`, `httpgw` `TestToolListFromEventStreamUpdatesCatalog` |
| Tool hints | MCP `readOnlyHint`, `destructiveHint` (untrusted per the spec) | Used only to suggest a tier | `catalog` `TestChangedDescriptionDropsConfirmation` |
| JWT | RFC 7519, RFC 7515 | `none`, `HS*`, algorithm confusion, missing `kid`, issuer, audience, `exp`, `nbf`, `iat`, duplicate header members | `identity` `TestVerifyRefuses` |
| Signature algorithms | RFC 7518 (RS256, PS256, ES256), RFC 8037 (EdDSA) | Round trip with Go's crypto for each | `identity` `TestEveryAlgorithmVerifies` |
| JWK sets | RFC 7517, RFC 8037 | Encryption keys, keys without `kid`, RSA under 2048 bits left out | `identity` `TestEveryAlgorithmVerifies`, `jwks` test |
| Delegation | RFC 8693 `act`, RFC 9068 `client_id`, OIDC `azp` | Actor order | `identity` `TestActorOrder` |
| Audience per server | RFC 8707 resource indicators | A token for one server refused on another | `jwks` test, e2e `TestEnforceWithVerifiedIdentity` |
| Protected resource metadata | RFC 9728 | `resource`, `authorization_servers`, `bearer_methods_supported`; `WWW-Authenticate: Bearer resource_metadata=…`, `error="invalid_token"` (RFC 6750) | `httpgw` `TestUnauthenticatedGets401AndMetadata`, e2e |
| Cancelling a request | MCP 2025-06-18 and 2025-11-25 cancellation: `notifications/cancelled` with `requestId`, never for `initialize`; 2026-07-28: the closed stream is the signal | The cancellation and transport texts and `schema.ts` of each version | `httpgw` `TestA9CancelPerVersion` |
| Answers fetched in parts | MCP 2025-06-18 and 2025-11-25 transports, resumability: event ids unique in a session, `GET` with `Last-Event-ID`, a closed connection is no cancel | The transport text of each version | `gateway` `TestWhoseAnswerIsFetched`, `httpgw` `TestACallGoesOnBetweenItsConnections`, e2e `TestStoppedBetweenItsConnections` |
| Security events | RFC 8417 (SET), RFC 8936 (poll), RFC 8935 error codes, RFC 9493 subjects, Shared Signals Framework 1.0, CAEP, RISC | The published texts; Keycloak 26.8.4 with `--features=ssf` | `identity` `TestEventsRefused`, `FuzzVerifyEvent`, `ssf` tests, e2e `TestA10…`, `TestA11…`, `TestKeycloakEvents` |
| Token checks | RFC 7662 introspection | Keycloak 26.8.4 | `introspect` and `standing` tests, e2e `TestA10RevokedTokenStopsTheCall`, `TestKeycloakTokenChecks` |
| Patch signature | RFC 7515 compact JWS, RFC 8037 EdDSA | Changed payload, unknown key, wrong key, non-canonical payload, `alg: none` | `patch` `TestSignatures` |
| Signing keys | RFC 8037 OKP JWK | `doorward keygen`, `patch sign` | e2e |
| Hop-by-hop headers | RFC 9110 section 7.6.1 | `Connection` and the fields it names are dropped | `httpgw` `TestForwardsExactBytesAndHeaders` |
| Decision model | XACML / NIST SP 800-162 PEP-PDP-PAP; NIST SP 800-207 per-request decisions | Gateway enforces, `policy.Decide` decides, signed patches administer | Architecture |
| Rule semantics | As in Cedar: default deny, a matching deny wins | Property tests | `policy` `TestProperties` |

## Shirudo

Shirudo (OpenAI and Cisco, github.com/shirudo-dev/shirudo) lets agents
write kernel mitigations that the kernel loads only when signed. doorward
takes the same stance for access rules.

| Shirudo | doorward | Test |
|---|---|---|
| A upatch is identified by the digest of its content | A patch is identified by the SHA-256 of its canonical payload | `patch` tests |
| The kernel accepts only loaders signed by the operator's key | The rule set accepts only patches signed by a trusted key; a guardian key may never widen | `rules` `TestRefusals`, `patch` `TestCheckCodes` |
| The BPF verifier checks a program before it loads | The checker refuses a patch before it is accepted, with machine-readable codes | `patch` `TestCheckCodes` |
| An upatch's attach metadata is inside the signature | A rule's agent, server, operations and objects are inside the signature | `patch` `TestSignatures` |
| An unload directive is bound to the digest it removes | A revoke patch names the digest of the patch it revokes | `patch` `TestApply`, `TestCheckCodes` |
| A test-run program runs at load; a negative result fails it | A patch's self-test runs before acceptance; a wrong decision refuses it | `patch` `TestCheckCodes` (`self_test_failed`) |
| Detectors (`activity`, `hits`) before mitigations | Watch rules and observe mode before enforcement | `policy` `TestWatchAndExpiry` |
| Every change extends a TPM register; the operator predicts it offline | Every change is a patch record; the rule set version is recomputed by `doorward-verify` | `verify` `TestRewrittenJournalIsCaught` |
| Agents work through structured commands and skills | The guardian works through doorward's own MCP tools, recorded like any agent | e2e `TestGuardianProposesThroughTheGateway` |
| Enforcement in the kernel, out of root's reach | Enforcement at the gateway, which alone holds the upstream credential | e2e, demo check 5 |

What doorward adds where Shirudo has none:

| Gap in Shirudo | doorward |
|---|---|
| A signature never expires | A guardian patch must expire; the decision ignores expired rules (R-8) |
| Approval is the key holder | Two key roles: a guardian key may not widen (R-7) |
| A patch's correctness is the author's matter | Evidence binding: a guardian patch names only agents in its cited records (R-9); replay shows what it would change |

## End to end

| Check | Where |
|---|---|
| Observe mode records would-be denials and forwards | e2e `TestEndToEndObserveThenRules` |
| Catalog from the CI profile; grant by job | e2e `TestEndToEndObserveThenRules` |
| Enforcement with verified identity, credential injection, refusals | e2e `TestEnforceWithVerifiedIdentity` |
| Guardian proposal through the gateway, signed, effective | e2e `TestGuardianProposesThroughTheGateway` |
| The seven MVP checks, and two withdrawals during a running build, in containers | `make demo` |
| A running call stopped by a deny, by a revoke, by another instance's patch, by an event, by a token check; with the time from withdrawal to stop | e2e `TestA1…` to `TestA3…`, `TestA8…`, `TestA10…` |
| Calls that must not be stopped: expired token, expired grant, unrelated patches, bad events | e2e `TestA5…`, `TestA6…`, `TestA11…`; `gateway` `TestA7UnrelatedPatchesStopNothing` |
| A changed, removed or invented `stop` record is caught | `verify` tests |
| A rewritten journal is caught | `verify` tests, `rules` `TestTamperedJournalStopsLoading` |
| Concurrent writers keep one chain; the database refuses changes | `pg` tests |

## Independent review

A separate review of the trusted core on 26 Nov 2026 found one critical,
three high, four medium and several low findings, each with a scenario.
All are fixed, each with a test that reproduces the scenario.

| Finding | Severity | Fix | Test |
|---|---|---|---|
| Names differing only in case (or by Unicode folding) were read one way by doorward and another by `encoding/json` upstreams: `ping` decided, `tools/call` run | critical | Fold collisions and case variants of protocol names are unreadable; an object argument a folding upstream reads differently denies the call | `message` `TestUnreadable`, `httpgw` `TestCaseVariantSmuggleIsRefused`, `gateway` `TestObjectThatAFoldingUpstreamReadsDifferently` |
| 401 calls named the agent of an unverified token and fed the guardian | high | Detectors skip them; the checker refuses such evidence (`evidence_unverified`) | `detect` `TestForgedIdentitiesAreIgnored`, `patch` `TestCheckCodes` |
| A trust record in the journal could add a key | high | Only configured keys verify patches; R-7 rechecked on replay; `doorward-verify --keys` | `rules` `TestTrustComesFromConfigurationOnly`, `TestGuardianWidenInTheJournalIsRefused`, `verify` `TestPinnedKeys` |
| Concurrent submits wrote a stale `rules_before` and broke restarts | high | Append only if no patch arrived since the rule set was read; stale rules fail closed (F-13) | `rules` `TestConcurrentSubmitsKeepOneVersionChain`, `gateway` `TestStaleRulesFailClosed` |
| doorward's tool server was in observe mode | medium | Always enforced | `gateway` `TestAlwaysEnforce`, e2e |
| GET/DELETE bodies and the query string reached the upstream | medium | Unreadable; query not forwarded | `message` `TestOnlyPostCarriesAMessage` |
| Gap counter raced | medium | Written once under its own lock | `gateway` `TestGapWrittenOnceUnderConcurrency` |
| `tasks/*` allowed for every caller | medium | Need rules | `message` `TestProtocolAndOthers` |
| Locks held across I/O; oversized shapes; baseline object edge; verifier leniency; `crit` | low | See the commits of 26 Nov 2026 | Package tests |

A second pass over the fixes on the same day found one high and five low
findings, four of them introduced by the fixes. All are fixed:

| Finding | Severity | Fix | Test |
|---|---|---|---|
| Replay checked a recorded patch's key and R-7 only: a narrow-only, observe-only or emptied key's patch of another class, or a guardian patch without expiry or evidence, applied through the database or a second instance; `doorward-verify` accepted them too | high | Replay and the verifier check the key's classes, `retired_after`, and a guardian key's R-8 and R-9 bounds from the record's `ts` | `rules` `TestJournalPatchesAreRecheckedAgainstTheirKey`, `TestRetiredKey`, `patch` `TestRecheck`, `verify` `TestPinnedKeys`, `TestGuardianEvidenceMustBeAttributable` |
| A forged token recorded while rules were stale lost its `unauthenticated` reason | low | Stale refusal only for authenticated calls | `gateway` `TestStaleRulesFailClosed` |
| Callers during the first JWKS fetch got no keys; a cancelled caller cost the fetch | low | Detached fetch; callers without keys wait for it | `jwks` `TestCallersDuringAFetchWaitForIt` |
| A catalog refresh could put back an older tool set | low | Tools carry their record's seq | `catalog` `TestRefreshDoesNotUndoANewerToolSet` |
| The verifier refused names differing by case folding, which older argument shapes hold | low | Exact names, each kind's member list | `verify` `TestMembersAreReadByExactName` |
| Submit retried without delay and could fail under contention | low | Jittered doubling backoff, eight attempts | `rules` `TestManyInstancesSubmittingAtOnceAllSucceed` |

## Review of withdrawal

Reviewers who had only the task and the diff tried to break W-1 to W-6 on
24 Dec 2026. The high and medium findings, all fixed:

| Finding | Severity | Fix | Test |
|---|---|---|---|
| A database connection that hangs stopped every check of the rules, with `/healthz` ok | high | A deadline per refresh; late means stale (F-20) | e2e `TestA8StoppedWithTheDatabaseGone`, `TestDeadDatabaseConnections` |
| A call whose answer comes in parts (`GET` with `Last-Event-ID`) outlived a withdrawal | high | It stays tracked without a connection; the rest of its answer belongs to it | e2e `TestStoppedBetweenItsConnections`, `httpgw` `TestACallGoesOnBetweenItsConnections` |
| With the journal down, security events were not even fetched | high | Stop first, record second | `standing` `TestA8EventsStopWithoutTheJournal` |
| Refusals during an outage counted as probing, and the guardian proposed denies | high | They are no evidence | `detect` `TestAnOutageIsNoProbing` |
| A long `Last-Event-ID` was hashed for every remembered request under the lock each withdrawal needs | high | Hashed once, searched without the lock | `gateway` `TestALongEventIDDelaysNobody` |
| An agent that hangs up could fill the memory, or have its own call forgotten | high | A limit per agent, then its next call is refused | `gateway` `TestTooManyUnanswered`, `TestCallsWithoutAConnectionAreBounded` |
| Long evidence held up every other patch for 10 s, on all instances | high | Read before the lock; 1,000 records | `rules` `TestEvidenceHoldsUpNoWithdrawal`, `TestUnreadEvidenceIsNoVerdict` |
| A second request with a running call's `id` took the cancel's place | medium | Refused while the first runs | `httpgw` `TestTheCancelFindsTheCall` |
| `504` from a proxy, or a redirect, separated the call from its cancel | medium | Neither ends it; the cancel goes where the call went | `httpgw` `TestTheCancelFindsTheCall`, `TestTheCancelFollowsTheCall` |
| The rest of a stopped answer could be had by way of another session or an old event | medium | An unknown event may be of any of the agent's calls | `gateway` `TestAnUnknownEventMayBeOfAnyCall` |
| A tool server's own request, or a stream of unknown origin, passed for the answer | medium | An answer has a result or an error; what is not known counts for nothing | `message` `TestAnswer`, `httpgw` `TestAnUnknownStreamIsNotTheAnswer` |
| A restart with many recorded events, or a server put in enforce mode after one, let covered tokens work | medium | All are read before serving, and checked at every rule change | e2e `TestARestartForgetsNoEvent`, `gateway` `TestEnforceFindsEarlierEvents` |
| One token, one event or one provider in trouble delayed the others | medium | Each is asked, stopped and read by itself | `standing` `TestAFailingTokenDelaysNoOther`, `TestManyStopsDelayNoOtherEvent`, `TestAProviderThatHangs` |
| The report called a call "not stopped" whose record was still waiting | medium | A group of its own | `audit` `TestReportOfAPatch` |
| An answer fetched in another session, with the same ids, passed for that of a running call: the withdrawal then missed the call | high | Only an event of the call's own session counts as its answer | `httpgw` `TestAnotherSessionDoesNotHideACall`, `gateway` `TestAForgottenEventIsNotTakenForAnothers` |
| One person's withdrawal cut and refused the streams of other people who use the same agent | high | By agent and person | `httpgw` `TestOnePersonsStopLeavesTheOthers` |
| A flood of refused calls held every database connection: patches were read up to 26 s late, and every call was refused | high | Connections of their own | `pg` `TestWithdrawalsHaveTheirOwnConnections`, e2e `TestAFloodDelaysNoWithdrawal` |
| The instance that accepted a patch marked its proposal first and stopped calls after | high | Stop first | `rules` `TestTheProposalDelaysNoStop` |
| One person's unanswered calls had the calls of others refused | medium | A limit per person | `gateway` `TestOnePersonsCallsCountForNoOther` |
| An agent with thousands of tokens delayed the check of all others past 5 s | medium | Turns by agent and person, rounds of 2 s | `gateway` `TestTokensAreAskedAboutInTurns`, `TestARoundEndsInTime` |
| The protocol version an agent names hid its call from the stop | medium | A call that was given event ids goes on, whatever is named | `httpgw` `TestTheVersionNamedDoesNotHideACall` |
| The report left out calls that another instance let in before it heard of the withdrawal | medium | A group of its own | `audit` `TestReportOfCallsLetInAfterwards` |
| `doorward-verify` accepted event stops that contradict their signal's time or person | medium | Both are checked | `verify` `TestStopsHeldAgainstTheirSignal` |
