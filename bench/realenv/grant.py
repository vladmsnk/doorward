"""Takes doorward from an empty journal to enforcing, the way its README describes: list tools, confirm, grant, enforce."""
import datetime
import json
import subprocess
import sys
import time

from access import DOORWARD_RULES
from client import Session
from company import SERVERS
from lab import DOORWARD, HERE, http, retry


def dw(*args, stdin=None):
    r = subprocess.run(["docker", "compose", "exec", "-T", "doorward", "/doorward", *args], cwd=HERE, input=stdin, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError("doorward %s: %s" % (" ".join(args), r.stderr))
    return r.stdout


def submit(patch):
    dw("patch", "submit", "--config", "/data/doorward.json", stdin=dw("patch", "sign", "--key", "/data/person.jwk", stdin=patch))


def patch(cls, **members):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return json.dumps(dict({"type": "doorward.patch.v1", "class": cls, "issued": now}, **members))


def main():
    retry(lambda: http.get(DOORWARD + "/healthz").raise_for_status())
    submit(patch("settings", modes=[{"server": s, "mode": "enforce"} for s in SERVERS]))
    time.sleep(2.5)                                       # doorward reads new patches every 2 s
    for s in SERVERS:
        r = Session("doorward", s, "code-bot").send({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        r.raise_for_status()
        time.sleep(0.5)
        submit(dw("catalog", "draft", "--config", "/data/doorward.json", "--server", s, "--profile", "/data/profile-%s.json" % s))
    submit(patch("widen", note="bench/realenv/access.py", rules=[
        dict({"agent": a, "server": s, "ops": ops, "effect": "allow"}, **({"objects": objects} if objects else {}))
        for a, s, ops, objects in DOORWARD_RULES]))
    time.sleep(2.5)
    print("doorward enforces", file=sys.stderr)


if __name__ == "__main__":
    main()
