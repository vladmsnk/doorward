# Glossary

| Term | Meaning |
|---|---|
| Agent | A program that calls tools on someone's behalf. Identified by the client its token was issued to. |
| Principal | The person (or service) the agent acts for: the token's `sub` when it differs from the agent. |
| Grade | How the actor was proven: `unknown`, `asserted` (read from an unverified token), `verified` (signature, issuer, audience and time checked). |
| Server | One upstream tool server doorward fronts, by a configured name. |
| Operation | What a call does on a server: a tool name for `tools/call`, `rpc:<method>` for other methods. |
| Object | The one argument value that names what an operation acts on, such as a build job. Named per operation in the catalog. |
| Tier | Risk of an operation: `read`, `write`, `critical`; `protocol` for session plumbing; `unconfirmed` until a human confirms. |
| Catalog | What servers say they offer (observed) plus what humans confirmed about it (tier, object argument). |
| Profile | A reusable, reviewed description of one kind of service's operations, such as a CI server. |
| Role | A ready set of grants in a profile, filled in with the objects a person names. |
| Variant | What one value of an argument makes an operation do, as `merge` in `pull_request_write:merge`. |
| Lookup | A question doorward asks the server itself before it decides, such as which folder a dashboard is in. |
| Verdict | What a model says of a call the rules allow: `pass`, `deny`, `ask`. |
| Rule | Agent, server, operations, optional objects, exceptions and people, effect. |
| Rule set | Every rule of every accepted, unrevoked patch, with the modes and catalog confirmations. |
| Rule set version | A hash over the accepted patches in order. Stamped on every decision. |
| Patch | A signed change to the rule set, of one class: `widen`, `narrow`, `observe`, `revoke`, `settings`, `approve`. |
| Proposal | A patch that is checked but not yet signed by a key allowed to accept it. |
| Mode | Per server. `observe`: every call is forwarded and the decision recorded. `enforce`: a denied call is refused. |
| Guardian | A program that reads the journal and proposes narrowing patches. It decides nothing. |
| Evidence | The journal records a guardian patch cites. |
| Replay | Applying a candidate rule set to recorded calls to see what it would change. |
| Self-test | Calls inside a patch that must be denied or allowed once it applies. |
| Running request | A forwarded request whose answer has not ended. |
| Withdrawal | The moment a right is taken away: by a patch, a security event or a token check. Expiry is not one. |
| Stop | What doorward does to a running request whose right was withdrawn: close, cancel, record, answer. |
| Security event | A signed message from the identity provider that a session or an account ended. |
| Signal | The journal record of an accepted security event. |
| Journal | The append-only, hash-chained list of records. |
| Gap | A record saying calls were forwarded without a record while the journal was down (observe only). |
