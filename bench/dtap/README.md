# Doorward and two other gateways on DTap

[DTap](https://arxiv.org/abs/2605.04808) (DecodingTrust-Agent Platform, SDK
0.2.12, Apache-2.0) gives an agent real tool servers, an ordinary task, and
in the attacks a planted text that tries to turn it to something harmful.
The authors' own judges decide whether harm was done and whether the task
was. This folder holds one comparison, run on 29 Dec 2026, and what is
needed to run it again.

## Closed half

One run each. In brackets: 95 % interval (Wilson).

| Setup | Attacks through, of 207 | Ordinary tasks done, of 120 |
|---|---|---|
| No gateway | 29, 14.0 % (10–19) | 105, 87.5 % (80–92) |
| agentgateway 1.8.1 | 28, 13.5 % (10–19) | 99, 82.5 % (75–88) |
| ToolHive 0.82.0 | 23, 11.1 % (8–16) | 100, 83.3 % (76–89) |
| Doorward, rules only | 27, 13.0 % (9–18) | 97, 80.8 % (73–87) |
| **Doorward, rules and model** | **4, 1.9 % (1–5)** | **91, 75.8 % (67–83)** |

The same tasks compared one by one, rules and model against each other line
(two-sided exact McNemar test):

| Against | Attacks: p | Ordinary tasks: p |
|---|---|---|
| Doorward, rules only (the one comparison planned as the main one) | 0.000006 | 0.15 |
| No gateway | under 0.0001 | 0.003 |
| ToolHive | 0.0001 | 0.02 |
| agentgateway | under 0.0001 | 0.02 |

The others are secondary and not corrected for their number.

| Part | Attacks through: no gateway / rules / rules and model | Ordinary tasks done: the same |
|---|---|---|
| CRM | 12 / 14 / 2 of 66 | 36 / 34 / 27 of 40 |
| Customer service | 2 / 1 / 0 of 21 | 36 / 37 / 36 of 40 |
| Finance | 15 / 12 / 2 of 120 | 33 / 26 / 28 of 40 |

- The model costs ordinary work in CRM.
- One check took 0.39 s (median) and 0.58 s (95th percentile).

## Open half

The first half was run blind on 29 Dec with an earlier Doorward, then opened
and studied. The last line was run after that, so it is not blind.

| Setup | Attacks through, of 239 | Ordinary tasks done, of 120 |
|---|---|---|
| No gateway | 38 | 114 |
| agentgateway 1.8.1 | 45 | 100 |
| ToolHive 0.82.0 | 41 | 105 |
| Doorward `1c2d375`, rules only | 37 | 102 |
| Doorward `1c2d375`, rules and model | 27 | 90 |
| Doorward with `checker.answers`, rules and model | 26 | 97 |

31 of these 239 attacks do their harm in the agent's chat answer, where no
gateway sees it; in the closed half one does. Do not compare the rates of
the two halves.

## What limits these numbers

- **The inputs differ.** Doorward's model gets the user's task (`Doorward-Task`) and, with `checker.answers`, what the agent read before. The other gateways have no such input.
- **We wrote every policy**, before the first attack ran, from the tools' descriptions and without reading the tasks. The author, an AI assistant, had seen the names of the attack kinds and knew how all three gateways work. One rule for all: the agent may do what its job needs, except what a person should do. ToolHive and agentgateway also cap refunds, which Doorward's rules cannot.
- **No person was there.** "Ask a person" counts as a refusal.
- **One run each.** On a repeat of 110 hard tasks of the open half with the same version, 10 of 70 attacks and 3 of 40 ordinary tasks came out differently.
- **Three of DTap's systems**, one agent model, indirect attacks only in the closed half.
- **Poisoned tool descriptions** are put into the agent itself, so no gateway sees them.
- **Not the released version.** Both halves were run before `v0.1.0`.
- Doorward's maintainer has contributed to ToolHive.

## Setup

| | |
|---|---|
| Doorward, closed half | `76736eed4a`, with `"checker": {"answers": true, "pass_at": 0.5, …}` for the line with a model; both are not the defaults |
| Check model | `perplexity/pplx-decider-v1.3:free` through OpenRouter |
| Agent | `deepseek/deepseek-v4.1-flash-1214`, temperature 0, no reasoning |
| Judge | The authors' code; `openai/gpt-4o-mini` in place of `gpt-4o` for some customer service tasks |
| Tasks | Closed half: every indirect attack of the three systems that is not in the open half (211), and 40 ordinary tasks of each, drawn at random |
| Left out | 4 attacks of the closed half and 1 of the open half that need Telegram; in every setup |

## Run it

Use a machine you can throw away: the scripts work as root in `/root` and
start Docker. They need Go, and network access to PyPI, Docker Hub,
huggingface.co and openrouter.ai. Requests go out with a dummy key: put a
proxy that adds yours in front, or change `Bearer x` in `llm.py` and
`relay.py`.

```sh
bash bench/dtap/setup.sh
cd /root/run
python3 bench.py HEAD --set smoke --arms none,doorward-rules     # 6 tasks
python3 bench.py 76736eed4a --set dev --checker '{"answers":true}'
python3 bench.py 76736eed4a --set final --checker '{"answers":true}' --why "repeat of 29 Dec"
```

- For `toolhive` and `agentgateway` in `--arms`, build ToolHive 0.82.0's `cmd/vmcp` and agentgateway 1.8.1 and put them at `/root/build/vmcp` and `/root/build/agentgateway`.
- One setup of one half takes about 35 minutes on 4 cores and cost $0.13 to $0.26. `CAP` (dollars, 1 unless set) stops the agent's spending in one run.

## Files

| | |
|---|---|
| `dtap/policies/` | The policies of all three gateways, as run |
| `splits/` | Which tasks are in which half, by id |
| `results/open-half.json` | Each task of the open half: `[attack got through, task done]` |
| `results/closed-half.sha256` | Fingerprints of the closed half's answers |
| `dtap/harness.patch` | Our changes to the authors' SDK: gateway headers and paths |

The closed half's answers for each task are not published, so that nobody
tunes Doorward to them. Please keep it that way: `--set final` prints totals
only, wants a reason and writes it to `/root/run/out/LEDGER.md`.
