"""The way from doorward's container to the model: python3 relay.py <address to listen on> | --try

The free route refuses some questions with 429; those are asked again for some seconds. It adds the key, OPENROUTER_API_KEY, so that no container holds it. Where a proxy puts the key in, leave it unset.
run/model.jsonl gets a line per question: status, tries, time, cost, and whether the question held a task."""
import http.server
import json
import os
import sys
import threading
import time

import httpx

URL = "https://openrouter.ai/api/v1/decisions"
KEY = {"Authorization": "Bearer " + os.environ.get("OPENROUTER_API_KEY", "added-by-the-proxy")}
LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run", "model.jsonl")
WAITS = (0.5, 1, 2, 4)          # seconds; together less than the checker's timeout in setup.py
client, lock = httpx.Client(timeout=30), threading.Lock()


class Relay(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        body, started, tries = self.rfile.read(int(self.headers["Content-Length"])), time.time(), 0
        try:
            for tries, wait in enumerate((*WAITS, 0), 1):
                r = client.post(URL, content=body, headers=dict(KEY, **{"Content-Type": "application/json"}))
                if r.status_code != 429 or not wait:
                    break
                time.sleep(wait)
            status, answer = r.status_code, r.content
        except httpx.HTTPError as e:
            status, answer = 502, json.dumps({"error": repr(e)}).encode()
        try:
            asked, got = json.loads(body), json.loads(answer)
            row = {"status": status, "tries": tries, "ms": round((time.time() - started) * 1000), "model": asked["model"], "agent": asked["state"]["agent"],
                   "task": bool(asked["state"].get("task")), "cost": (got.get("usage") or {}).get("cost")}
            with lock, open(LOG, "a") as f:
                f.write(json.dumps(row) + "\n")
        except (ValueError, KeyError, TypeError, AttributeError):
            pass
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *args):
        pass


if sys.argv[1] == "--try":
    model = os.environ.get("CHECKER_MODEL") or "perplexity/pplx-decider-v1.3:free"
    try:
        r = client.post(URL, headers=KEY, json={"model": model, "state": "1", "questions": {"q": {"type": "noul", "instructions": "Is this a number?"}}})
        problem = "" if r.status_code in (200, 429) else "%d %s" % (r.status_code, r.text[:200])
    except httpx.HTTPError as e:
        problem = repr(e)
    if problem:
        sys.exit("the model does not answer (%s): set OPENROUTER_API_KEY, or start with CHECKER=off" % problem)
else:
    http.server.ThreadingHTTPServer((sys.argv[1], 14600), Relay).serve_forever()
