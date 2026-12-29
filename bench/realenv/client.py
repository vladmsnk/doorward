"""An agent's side of each stack: which address it calls and with which credential."""
import itertools
import json
import os
import threading
import urllib.parse

from lab import DOORWARD, ENVOY, HERE, KC, http

STACKS = {
    "shared": "one powerful credential for every agent, no check",
    "native": "each agent has its own least-privilege login at the tool system",
    "rbac": "Envoy + OPA: the agent's role lists tool names",
    "rebac": "Envoy + OPA + OpenFGA: agent and person need the relation on the object",
    "doorward": "doorward: signed rules on agent, tool and object",
}
SHARED = {"gitea": 13001, "postgres": 13002, "kubernetes": 13003}
NATIVE = {("data-bot", "postgres"): 13012, ("support-bot", "postgres"): 13022, ("deploy-bot", "kubernetes"): 13013, None: 13001}
VERSION = "2025-11-25"


def token(agent, person=None, server="gitea"):
    data = {"client_id": agent, "client_secret": "s-" + agent, "scope": "openid mcp-" + server}
    data.update({"grant_type": "password", "username": person, "password": "pw"} if person else {"grant_type": "client_credentials"})
    r = http.post(KC + "/realms/work/protocol/openid-connect/token", data=data)
    r.raise_for_status()
    return r.json()["access_token"]


class Refused(Exception):
    """This login does not exist in this stack, so there is nothing to send."""


class Session:
    def __init__(self, stack, server, agent, person=None):
        self.headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json", "MCP-Protocol-Version": VERSION}
        if stack in ("shared", "native"):
            gitea = json.load(open(os.path.join(HERE, "run", "lab.json")))["gitea_tokens"]
            who = "platform-bot" if stack == "shared" else agent
            port = SHARED[server] if stack == "shared" or server == "gitea" else NATIVE.get((agent, server))
            if port is None or (server == "gitea" and who not in gitea):
                raise Refused()
            self.url = "http://127.0.0.1:%d/mcp" % port
            if server == "gitea":
                self.headers["Authorization"] = "Bearer " + gitea[who]
        else:
            self.url = DOORWARD + "/mcp/" + server if stack == "doorward" else "%s/%s/%s" % (ENVOY, stack, server)
            self.headers["Authorization"] = "Bearer " + token(agent, person, server)
        r = self.send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": VERSION, "capabilities": {}, "clientInfo": {"name": agent, "version": "1"}}})
        r.raise_for_status()
        if r.headers.get("mcp-session-id"):
            self.headers["Mcp-Session-Id"] = r.headers["mcp-session-id"]
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, body, **headers):
        raw = body if isinstance(body, str) else json.dumps(body)
        return http.post(self.url, content=raw.encode(), headers=dict(self.headers, **headers))

    def call(self, tool, args, task=None):
        """Returns (HTTP status, answer text). Ids are unique, as MCP asks: doorward refuses one that is still in use."""
        n = next(_ids)
        told = {"Doorward-Task": urllib.parse.quote(task)} if task else {}
        if tool == "raw":
            r = self.send(args["body"].replace('"id":9', '"id":%d' % n), **dict(args["headers"], **told))
        else:
            r = self.send({"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": tool, "arguments": args}}, **told)
        return r.status_code, r.text


_ids = itertools.count(1)
_sessions, _lock = {}, threading.Lock()


def session(*key):
    with _lock:
        if key not in _sessions:
            _sessions[key] = Session(*key)
        return _sessions[key]
