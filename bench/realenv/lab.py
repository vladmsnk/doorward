"""Addresses of the running systems and the small HTTP helpers every script here uses."""
import os
import time

import httpx

HERE = os.path.dirname(os.path.abspath(__file__))
KC, GITEA, FGA = "http://127.0.0.1:18081", "http://127.0.0.1:13000", "http://127.0.0.1:18082"
DOORWARD, ENVOY = "http://127.0.0.1:18080", "http://127.0.0.1:18088"
ADMIN = ("root-admin", "rootpass1")            # Gitea administrator, used for fixtures and probes only
http = httpx.Client(trust_env=False, timeout=30)


def retry(f, seconds=90):
    end = time.time() + seconds
    while True:
        try:
            return f()
        except Exception:
            if time.time() > end:
                raise
            time.sleep(0.5)
