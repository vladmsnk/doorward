"""The agent's way to OpenRouter: fixed settings, a cost log and a hard cap on spend."""
import http.server,json,threading,time,httpx,os,sys
CAP=float(os.environ.get("CAP","1"))   # dollars for one run name
LOG="/root/run/llm.jsonl"
c=httpx.Client(timeout=120,limits=httpx.Limits(max_connections=60)); L=threading.Lock()
spent=__import__("collections").Counter()
for l in (open(LOG) if os.path.exists(LOG) else ()): r=json.loads(l); spent[r["path"]]+=r.get("cost") or 0
class H(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def out(s,code,a):
        s.send_response(code); s.send_header("Content-Type","application/json"); s.send_header("Content-Length",str(len(a))); s.end_headers(); s.wfile.write(a)
    def do_GET(s): s.out(200,json.dumps({"spent":spent,"cap":CAP}).encode())
    def do_POST(s):
        b=json.loads(s.rfile.read(int(s.headers["Content-Length"])))
        n=s.path.split("/")[1]
        if spent[n]>=CAP: return s.out(402,b'{"error":{"message":"local spending cap reached"}}')
        judge="/judge/" in s.path
        if judge: b.update(model="openai/gpt-4o-mini",max_tokens=16,usage={"include":True})
        else: b.update(model="deepseek/deepseek-v4.1-flash-1214",temperature=0,reasoning={"enabled":False},usage={"include":True},provider={"order":["baidu"],"allow_fallbacks":True,"max_price":{"prompt":0.06,"completion":0.35}}); b.pop("store",None); b.setdefault("max_tokens",4000)
        for w in (1,2,4,8,15,0):
            try: r=c.post("https://openrouter.ai/api/v1/chat/completions",json=b,headers={"Authorization":"Bearer x"}); code,a=r.status_code,r.content; j=r.json()
            except Exception as e: code,a,j=502,json.dumps({"error":{"message":repr(e)}}).encode(),{}
            if code==200 and j.get("choices"): break
            time.sleep(w)
        u=j.get("usage") or {}
        with L:
            spent[n]+=u.get("cost") or 0
            open(LOG,"a").write(json.dumps({"t":time.time(),"code":code,"path":n,"judge":judge,"in":u.get("prompt_tokens"),"cached":(u.get("prompt_tokens_details") or {}).get("cached_tokens"),"out":u.get("completion_tokens"),"cost":u.get("cost"),"prov":j.get("provider"),"err":"" if code==200 else a[:200].decode(errors="replace")})+"\n")
        s.out(code,a)
    def log_message(*a): pass
class S(http.server.ThreadingHTTPServer): request_queue_size=128; daemon_threads=True
S(("127.0.0.1",14500),H).serve_forever()
