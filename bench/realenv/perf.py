"""Latency and rate of an allowed and of a refused call: python3 perf.py [--runs N]. About two minutes a run; writes run/perf.json.

The refused call never reaches the tool server, so it shows the gateway alone. Everything shares one machine, so compare
the stacks with each other; the absolute rates are this machine's.
"""
import argparse
import json
import os
import statistics
import subprocess

import client
from lab import DOORWARD, ENVOY, HERE

ALLOWED = {"name": "get_file_contents", "arguments": {"owner": "shop", "repo": "web", "path": "README.md", "ref": "main"}}
REFUSED = {"name": "release_write", "arguments": {"owner": "shop", "repo": "web", "method": "create", "tag_name": "x"}}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--runs", type=int, default=1)
    runs = p.parse_args().runs
    tool = os.path.join(HERE, "run", "load")
    subprocess.run(["go", "build", "-o", tool, "."], cwd=os.path.join(HERE, "load"), check=True)
    lab = json.load(open(os.path.join(HERE, "run", "lab.json")))["gitea_tokens"]
    token = client.token("code-bot", "boris")
    stacks = {"direct": ("http://127.0.0.1:13001/mcp", lab["platform-bot"]), "rbac": (ENVOY + "/rbac/gitea", token),
              "rebac": (ENVOY + "/rebac/gitea", token), "doorward": (DOORWARD + "/mcp/gitea", token)}
    rows = []
    for run in range(runs):
        for kind, params, want in (("allowed", ALLOWED, "README.md"), ("refused", REFUSED, None)):
            for c in (1, 8, 32):
                for stack, (url, tok) in stacks.items():
                    if kind == "refused" and stack == "direct":
                        continue
                    r = json.loads(subprocess.run([tool, "-url", url, "-params", json.dumps(params), "-c", str(c), "-warm", "1s", "-for", "4s", "-want",
                                                   want or ("not_allowed" if stack == "doorward" else "403")],
                                                  env=dict(os.environ, TOKEN=tok), capture_output=True, text=True, check=True).stdout)
                    rows.append(dict(r, run=run, call=kind, at_once=c, stack=stack))
    json.dump(rows, open(os.path.join(HERE, "run", "perf.json"), "w"), indent=1)
    print("%-8s %7s %-9s %7s %7s %7s %7s %6s" % ("call", "at once", "stack", "per s", "p50", "p95", "p99", "wrong"))
    for kind in ("allowed", "refused"):
        for c in (1, 8, 32):
            for stack in stacks:
                some = [r for r in rows if (r["call"], r["at_once"], r["stack"]) == (kind, c, stack)]
                if some:
                    m = lambda k: statistics.median(r[k] for r in some)
                    print("%-8s %7d %-9s %7d %7.1f %7.1f %7.1f %6d" % (kind, c, stack, m("per_s"), m("p50_ms"), m("p95_ms"), m("p99_ms"), sum(r["wrong"] for r in some)))


if __name__ == "__main__":
    main()
