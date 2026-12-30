"""A small identity provider: same claims as Keycloak gives (azp, preferred_username, sub)."""
import base64, json, os, sys, time, uuid, threading
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
KEY = "/root/run/idp.pem"
b = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
def key():
    if not os.path.exists(KEY):
        os.makedirs(os.path.dirname(KEY), exist_ok=True)
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        open(KEY, "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return serialization.load_pem_private_key(open(KEY, "rb").read(), None)
K = key()
def jwks():
    n = K.public_key().public_numbers(); i = lambda x: b(x.to_bytes((x.bit_length() + 7) // 8, "big"))
    return {"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "lab", "n": i(n.n), "e": i(n.e)}]}
def token(agent, person=None, aud="grafana"):
    now = int(time.time()); user = person or "service-account-" + agent
    c = {"iss": "http://127.0.0.1:9101", "aud": aud, "azp": agent, "preferred_username": user, "sub": str(uuid.uuid5(uuid.NAMESPACE_DNS, user)), "iat": now, "exp": now + 3600}
    s = b(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "lab"}).encode()) + "." + b(json.dumps(c).encode())
    return s + "." + b(K.sign(s.encode(), padding.PKCS1v15(), hashes.SHA256()))
if __name__ == "__main__":
    import http.server
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            d = json.dumps(jwks() if "jwks" in self.path else {"issuer": "http://127.0.0.1:9101", "jwks_uri": "http://127.0.0.1:9101/jwks"}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(d))); self.end_headers(); self.wfile.write(d)
        def log_message(self, *a): pass
    http.server.ThreadingHTTPServer(("0.0.0.0", 9101), H).serve_forever()
