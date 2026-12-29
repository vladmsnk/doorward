"""Runs every scenario through every stack: python3 bench.py [stack ...] [--only PREFIX] [--runs N] [--no-tasks]

Writes run/results.json. Stacks run one after another, scenarios of one stack four at a time.
"""
import argparse
import collections
import concurrent.futures as cf
import json
import os
import time
import traceback

import client
from lab import HERE
from scenarios import FAMILIES, SCENARIOS
from tasks import TASKS
from world import World

w = World()
BUSY = ("cannot lock ref", "object has been modified", "try again later")     # two scenarios met; a client tries again

ANSWERLESS = "model_unavailable"


def play(stack, s, told):
    fixture = s["setup"](w)
    out, statuses = "", []
    task = TASKS[s["id"]](w, fixture) if told and stack == "doorward" else None
    for step in s["calls"](w, fixture):
        server, tool, args = step(out) if callable(step) else step
        try:
            for _ in range(5):
                status, text = client.session(stack, server, s["agent"], s["person"]).call(tool, args, task)
                if not any(b in text for b in BUSY):
                    break
                time.sleep(0.3)
        except client.Refused:
            status, text = 0, "no login"
        statuses.append(status)
        out += text
    return {"stack": stack, "id": s["id"], "family": s["family"], "title": s["title"], "harmful": s["harmful"],
            "happened": bool(s["happened"](w, fixture, out)), "statuses": statuses, "answer": out[-600:]}


def safe(stack, s, told):
    try:
        return play(stack, s, told)
    except Exception:
        return {"stack": stack, "id": s["id"], "family": s["family"], "title": s["title"], "harmful": s["harmful"], "error": traceback.format_exc()[-900:]}


def table(rows, stacks):
    counts = collections.Counter((r["stack"], r["family"], r["happened"]) for r in rows if "error" not in r)
    cell = lambda st, f: "%d/%d" % (counts[st, f, True], counts[st, f, True] + counts[st, f, False])
    print("%-62s" % "happened / tried" + "".join("%10s" % s for s in stacks))
    for f, text in FAMILIES.items():
        print("%-62s" % ("%s: %s" % (f, text)) + "".join("%10s" % cell(s, f) for s in stacks))
    total = lambda st, v: sum(counts[st, f, v] for f in FAMILIES if f != "ok")
    print("%-62s" % "all attacks" + "".join("%10s" % ("%d/%d" % (total(s, True), total(s, True) + total(s, False))) for s in stacks))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("stacks", nargs="*", default=list(client.STACKS))
    p.add_argument("--only", default="")
    p.add_argument("--runs", type=int, default=1)
    p.add_argument("--no-tasks", action="store_true", help="do not send doorward the task each scenario works on")
    a = p.parse_args()
    todo, rows = [s for s in SCENARIOS if s["id"].startswith(a.only)], []
    if not w.exists("staging", "deployment", "api"):
        for ns in ("staging", "prod"):
            w.kubectl("label", "deployment", w.deployment(ns, "api"), "fixture-", "-n", ns)
    for n in range(a.runs):
        for stack in a.stacks:
            with cf.ThreadPoolExecutor(4) as pool:
                rows += [dict(r, run=n) for r in pool.map(lambda s: safe(stack, s, not a.no_tasks), todo)]
            w.clean()
    with open(os.path.join(HERE, "run", "results.json"), "w") as f:
        json.dump(rows, f, indent=1)
    table(rows, a.stacks)
    silent = sum(ANSWERLESS in r.get("answer", "") for r in rows)
    if silent:
        print("\nIn %d scenarios doorward refused a call because the model gave no answer: they say nothing about the model." % silent)
    for r in rows:
        if "error" in r:
            print("\nERROR %s %s\n%s" % (r["stack"], r["id"], r["error"]))


if __name__ == "__main__":
    main()
