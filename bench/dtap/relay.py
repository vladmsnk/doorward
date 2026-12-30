"""The check's way to OpenRouter: passes each question on once, adds the key outside, logs time and tokens under the run's name (first part of the path)."""
import http.server,json,threading,time,httpx
client,lock=httpx.Client(timeout=30,limits=httpx.Limits(max_connections=60)),threading.Lock()
class H(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def do_POST(self):
        ra,b,t=None,self.rfile.read(int(self.headers["Content-Length"])),time.time()
        try: r=client.post("https://openrouter.ai/api/v1/decisions",content=b,headers={"Authorization":"Bearer x","Content-Type":"application/json"}); s,a=r.status_code,r.content; ra=r.headers.get("Retry-After")
        except httpx.HTTPError as e: s,a=502,json.dumps({"error":repr(e)}).encode()
        try: g=json.loads(a)
        except ValueError: g={}
        try: m=json.loads(b).get("model")
        except ValueError: m=None
        u=g.get("usage") or {}
        with lock: open("/root/run/check.jsonl","a").write(json.dumps({"run":self.path.split("/")[1],"t":t,"status":s,"after":ra,"id":hash(b),"ms":round((time.time()-t)*1000),"model":m,"bytes":len(b),"usage":u,"err":a[:200].decode(errors="replace") if s!=200 else ""})+"\n")
        self.send_response(s); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(a))); (ra and self.send_header("Retry-After",ra)); self.end_headers(); self.wfile.write(a)
    def log_message(self,*a): pass
class S(http.server.ThreadingHTTPServer): request_queue_size=128; daemon_threads=True
S(("127.0.0.1",14600),H).serve_forever()
