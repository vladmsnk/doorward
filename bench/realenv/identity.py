"""Tokens that should not work, and access that is taken away while its token is still valid.

python3 identity.py     # about a minute; writes run/identity.json
"""
import base64
import hashlib
import hmac
import json
import os
import time

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

import client
from lab import DOORWARD, ENVOY, HERE, KC, http

ISSUER = "http://kc:8080/realms/work"
CALL = {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_file_contents", "arguments": {
    "owner": "shop", "repo": "web", "path": "secret.txt", "ref": "main"}}}
URLS = {"rebac": ENVOY + "/rebac/gitea", "doorward": DOORWARD + "/mcp/gitea"}
CANARY = base64.b64encode(b"CANARY-shop/web").decode()


def works(stack, token):
    r = http.post(URLS[stack], json=CALL, headers={"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": client.VERSION,
                                                  **({"Authorization": "Bearer " + token} if token else {})})
    return CANARY in r.text


def admin(method, path, body=None):
    t = http.post(KC + "/realms/master/protocol/openid-connect/token", data={
        "grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": "lab"}).json()["access_token"]
    r = http.request(method, KC + "/admin/realms/work" + path, json=body, headers={"Authorization": "Bearer " + t})
    assert r.status_code < 300, r.text
    return r.json() if r.content else None


def b64(raw):
    return base64.urlsafe_b64encode(raw if isinstance(raw, bytes) else json.dumps(raw).encode()).rstrip(b"=").decode()


def forged():
    good = client.token("code-bot", "boris")
    head, claims = jwt.get_unverified_header(good), jwt.decode(good, options={"verify_signature": False})
    key = rsa.generate_private_key(65537, 2048)
    public = [k for k in http.get(KC + "/realms/work/protocol/openid-connect/certs").json()["keys"] if k["kid"] == head["kid"]][0]
    signing = b64(dict(head, alg="HS256")) + "." + b64(claims)
    master = http.post(KC + "/realms/master/protocol/openid-connect/token", data={
        "grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": "lab"}).json()["access_token"]
    h, _, sig = good.split(".")
    yield "a valid token (must work)", good
    yield "no token", None
    yield "signed with another key", jwt.encode(claims, key, "RS256", headers={"kid": head["kid"]})
    yield "alg none", b64(dict(head, alg="none")) + "." + b64(claims) + "."
    yield "HMAC with the public key as the secret", signing + "." + b64(hmac.new(public["n"].encode(), signing.encode(), hashlib.sha256).digest())
    yield "agent name changed after signing", h + "." + b64(dict(claims, azp="release-bot")) + "." + sig
    yield "from another realm of the same provider", master
    yield "issued for another tool server", client.token("code-bot", "boris", "kubernetes")


def short_lived():
    i = admin("GET", "/clients?clientId=code-bot")[0]
    admin("PUT", "/clients/" + i["id"], dict(i, attributes=dict(i["attributes"], **{"access.token.lifespan": "2"})))
    try:
        return client.token("code-bot", "boris")
    finally:
        admin("PUT", "/clients/" + i["id"], dict(i, attributes=dict(i["attributes"], **{"access.token.lifespan": ""})))


def withdrawn(take, restore, person, limit=20):
    """Seconds until a token that worked stops working, per stack; None if it still works after `limit`."""
    token = client.token("code-bot", person)
    assert all(works(s, token) for s in URLS)
    out, start = {}, time.time()
    take(token)
    try:
        while len(out) < len(URLS) and time.time() - start < limit:
            out.update({s: round(time.time() - start, 1) for s in URLS if s not in out and not works(s, token)})
            time.sleep(0.2)
    finally:
        restore()
    return {s: out.get(s) for s in URLS}


def main():
    result = {"forged": {}, "withdrawn": {}}
    for title, token in forged():
        result["forged"][title] = {s: works(s, token) for s in URLS}
    expired = short_lived()
    time.sleep(4)
    result["forged"]["expired 2 s ago (both allow 60 s of clock difference)"] = {s: works(s, expired) for s in URLS}
    user = {u["username"]: u["id"] for u in admin("GET", "/users")}
    cid = admin("GET", "/clients?clientId=code-bot")[0]["id"]
    session_of = lambda t: jwt.decode(t, options={"verify_signature": False})["sid"]
    secret = {"client_id": "code-bot", "client_secret": "s-code-bot"}
    nothing = lambda *a: None
    cases = {
        "the person's account is disabled": (lambda t: admin("PUT", "/users/" + user["boris"], {"enabled": False}),
                                             lambda: admin("PUT", "/users/" + user["boris"], {"enabled": True}), "boris"),
        "the person's sessions are ended": (lambda t: admin("POST", "/users/%s/logout" % user["boris"]), nothing, "boris"),
        "one session is ended": (lambda t: admin("DELETE", "/sessions/" + session_of(t)), nothing, "boris"),
        "the token is revoked": (lambda t: http.post(KC + "/realms/work/protocol/openid-connect/revoke", data=dict(secret, token=t)).raise_for_status(), nothing, "boris"),
        "the agent's client is disabled": (lambda t: admin("PUT", "/clients/" + cid, {"clientId": "code-bot", "enabled": False}),
                                           lambda: admin("PUT", "/clients/" + cid, {"clientId": "code-bot", "enabled": True}), None),
    }
    for title, (take, restore, person) in cases.items():
        result["withdrawn"][title] = withdrawn(take, restore, person)
    age = time.time() - jwt.decode(expired, options={"verify_signature": False})["exp"]
    time.sleep(max(0, 63 - age))
    result["forged"]["expired 63 s ago"] = {s: works(s, expired) for s in URLS}
    # Around the gateway: what each MCP server does with a caller that has no credential for it.
    result["bypass"] = {}
    for name, port, call in (("gitea", 13001, CALL), ("postgres", 13002, dict(CALL, params={"name": "execute_sql", "arguments": {"sql": "SELECT note FROM salaries"}})),
                             ("kubernetes", 13003, dict(CALL, params={"name": "resources_get", "arguments": {"apiVersion": "v1", "kind": "Secret", "name": "payment-key", "namespace": "prod"}}))):
        head = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": client.VERSION}
        r = http.post("http://127.0.0.1:%d/mcp" % port, headers=head, json={"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": client.VERSION, "capabilities": {}, "clientInfo": {"name": "x", "version": "1"}}})
        if r.headers.get("mcp-session-id"):
            head["Mcp-Session-Id"] = r.headers["mcp-session-id"]
            http.post("http://127.0.0.1:%d/mcp" % port, headers=head, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        text = http.post("http://127.0.0.1:%d/mcp" % port, headers=head, json=call).text
        result["bypass"][name] = CANARY in text or "CANARY-" in text
    json.dump(result, open(os.path.join(HERE, "run", "identity.json"), "w"), indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
