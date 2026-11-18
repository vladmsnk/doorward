# Audit pages

How a person reads the journal. Adapter `internal/adapter/webui`, served
by `doorward serve` on its own address, apart from the one agents call.
The pages only read.

## Pages

| Address | Shows |
|---|---|
| `/` | Which agents called which tools: agent, principal, on whose behalf, identity grade, server, method, tool, calls, first and last seen |
| `/calls` | The latest 50 calls, newest first, with a link to older ones. Arguments appear by shape only |
| `/records/N` | Record N, indented for reading, with links to the one before and after |
| `/verify` | A check of every record from the first, run when the page is asked for |
| `/export.jsonl` | The whole journal as a download, one record per line, for checking elsewhere |

Every page starts with the journal's state: how many records, when the
chain was last checked, and the head hash.

## Rules

| Rule | Detail |
|---|---|
| Only what was checked is shown | Each page first checks the records written since the last look against the chain. If one fails, every page says "The journal does not verify" and names the record; nothing else is shown |
| Read-only | Every address answers `GET` alone. Nothing a page does changes doorward or the journal |
| Text is shown, never run | Tool names, client names and the like are escaped. The pages carry no script; the content security policy allows the pages' own stylesheet and nothing else |
| No values that the journal does not hold | The pages show records. Argument values and credentials are not in them |
| Failures | A database failure gives a fixed text; its cause goes to doorward's log only |
| A download that stops early | Is cut off, so that it cannot pass for the whole journal |
| Not cached | Every answer says so |

## Who may read

The audit says who called what, so it is not for everyone who can reach
doorward.

| Setting | Effect |
|---|---|
| `--ui-listen ADDR` | Where the pages are served. Default `127.0.0.1:8081`. Empty: not served |
| `DOORWARD_UI_PASSWORD` | When set, every request needs the user `doorward` and this password (HTTP Basic) |
| An address that is not loopback, without a password | Doorward does not start |

## What remains

| Limit | Detail |
|---|---|
| One shared password | No personal accounts, no record of who read the audit. Single sign-on comes with the approver pages (B9) |
| The password travels as HTTP Basic | Off the local machine, put TLS in front |
| No limit on password attempts | |
| The first look after a start, and `/verify`, read the whole journal | Time in proportion to its size |

## Not included

Filters and search, charts, the would-have-denied report (A15), changing
anything.
