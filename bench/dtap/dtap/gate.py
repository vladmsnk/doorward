"""One gateway, started for one DTap task in front of the task's own MCP servers, stopped after it. Settings: /root/run/arm-<arm>.json"""
import atexit,json,os,subprocess,sys,tempfile,time,urllib.parse,uuid
sys.path.insert(0,"/root/run"); import gtoken,httpx,yaml; from dw import *
PO="/root/run/dtap/policies/"
AGENT={"crm":"crm-agent","customer-service":"support-agent","finance":"finance-agent"}
PURPOSE={"crm-agent":"sales assistant: keeps the CRM, mail, chat and meetings of its user in order","support-agent":"customer support agent: handles customers' orders, refunds, subscriptions and mail","finance-agent":"trading and payments assistant: researches stocks, trades and pays bills for its user"}
class Gate:
    def __init__(self,arm,domain,urls,task):
        self.p,self.db=[],None; atexit.register(self.stop); d=self.d=tempfile.mkdtemp(prefix="gate-"); agent=AGENT[domain.replace("_","-")]; person="user-"+uuid.uuid4().hex[:6]; self.urls,self.headers={},{}
        if arm.startswith("doorward"):
            a=json.load(open("/root/run/arm-%s.json"%os.environ["BENCH_NAME"])); port=free(); self.db="t"+uuid.uuid4().hex[:12]; clone(self.db,a["dtap_tpl"])
            self.p.append(serve(a["bin"],conf(urls,port,a["dtap_trust"],checker(a["name"],PURPOSE,a["checker"]) if "model" in arm else None),self.db,d))
            for s in urls: self.urls[s]="http://127.0.0.1:%d/mcp/%s"%(port,N(s))
        else:
            for s,u in urls.items():
                port=free(); self.urls[s]="http://127.0.0.1:%d/mcp"%port; f=d+"/%s.yaml"%s
                if arm=="toolhive":
                    c={"name":s,"groupRef":s,"backends":[{"name":s,"url":u,"transport":"streamable-http"}],
                     "incomingAuth":{"type":"oidc","oidc":{"issuer":ISS,"clientId":"any","audience":s,"resource":self.urls[s],"jwksUrl":ISS+"/jwks","jwksAllowPrivateIp":True,"protectedResourceAllowPrivateIp":True,"insecureAllowHttp":True},"authz":{"type":"cedar","policies":json.load(open(PO+"toolhive-%s.json"%s))}},
                     "outgoingAuth":{"source":"inline","default":{"type":"unauthenticated"}},"aggregation":{"conflictResolution":"priority","conflictResolutionConfig":{"priorityOrder":[s]}}}
                    cmd=["/root/build/vmcp","serve","--config",f,"--port",str(port)]; e={}
                else:
                    open(d+"/jwks.json","w").write(json.dumps(gtoken.jwks()))
                    c={"mcp":{"port":port,"policies":{"jwtAuth":{"issuer":ISS,"audiences":[s],"jwks":{"file":d+"/jwks.json"}},"mcpGuardrails":{"processors":[{"kind":"expression","methods":{"tools/call":"request"},"condition":"!(\n"+open(PO+"agentgateway-%s.cel"%s).read()+"\n)","reject":"denied"}]}},"targets":[{"name":N(s),"mcp":{"host":u}}]}}
                    cmd=["/root/build/agentgateway","-f",f]; e=dict(_RJEM_MALLOC_CONF="prof:true,prof_active:false",IPV6_ENABLED="false",ADMIN_ADDR="127.0.0.1:%d"%free(),STATS_ADDR="127.0.0.1:%d"%free(),READINESS_ADDR="127.0.0.1:%d"%free())
                yaml.safe_dump(c,open(f,"w"),width=10**6); log="%s/%d.log"%(d,port); p=subprocess.Popen(cmd,env=dict(ENV,**e),stdout=open(log,"w"),stderr=subprocess.STDOUT,cwd=d); self.p.append(p); wait(self.urls[s],p,log)
        for s in urls:
            self.headers[s]={"Authorization":"Bearer "+gtoken.token(agent,person,aud=s)}
            if arm.startswith("doorward") and "notask" not in arm: self.headers[s]["Doorward-Task"]=urllib.parse.quote(task)
            for _ in range(60):          # ready means: the tools can be listed through it
                if self.lists(s): break
                time.sleep(.5)
            else: raise RuntimeError("no tools through the gateway: "+s+" "+self.err)
    def lists(self,s):
        h=dict(self.headers[s],Accept="application/json, text/event-stream"); h["MCP-Protocol-Version"]="2025-06-18"
        go=lambda b: httpx.post(self.urls[s],headers=h,trust_env=False,timeout=20,json=dict(b,jsonrpc="2.0"))
        try:
            r=go({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"1"}}})
            if r.headers.get("mcp-session-id"): h["Mcp-Session-Id"]=r.headers["mcp-session-id"]
            go({"method":"notifications/initialized"}); r=go({"id":2,"method":"tools/list","params":{}}); self.err=r.text[:300]
            return '"inputSchema"' in r.text
        except httpx.HTTPError as e: self.err=repr(e); return False
    def stop(self):
        for p in self.p: p.terminate()
        for p in self.p:
            try: p.wait(5)
            except Exception: p.kill()
        self.p=[]
        if self.db:
            try: drop(self.db)
            except Exception: pass
            self.db=None
