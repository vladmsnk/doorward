"""Starts Doorward for the suite: a signed policy template per version and set, and servers that begin from it."""
import datetime,hashlib,json,os,socket,subprocess,time,httpx
H="/root/run"; ISS="http://127.0.0.1:9101"; PG="postgres://postgres:lab@127.0.0.1:15499/%s?sslmode=disable"
ENV={k:v for k,v in os.environ.items() if "proxy" not in k.lower()}
N=lambda s:s.replace("_","-")     # Doorward takes no underscore in a server's name
def free():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
def psql(q): subprocess.run(["docker","exec","dtpg","psql","-U","postgres","-qc",q],check=True,capture_output=True)
def clone(db,tpl):
    for k in range(40):
        try: return psql("CREATE DATABASE %s TEMPLATE %s"%(db,tpl))
        except subprocess.CalledProcessError as e: err=e; time.sleep(.5)
    raise RuntimeError(err.stderr.decode())
def drop(db): psql("DROP DATABASE IF EXISTS %s WITH (FORCE)"%db)
def wait(url,p,log):
    for _ in range(150):
        if p.poll() is not None: raise RuntimeError("gateway died: "+open(log).read()[-600:])
        try: httpx.get(url,trust_env=False,timeout=2); return
        except httpx.HTTPError: time.sleep(.1)
    raise RuntimeError("gateway not up: "+open(log).read()[-400:])
def conf(urls,port,trust,checker=None):
    c={"listen":"127.0.0.1:%d"%port,"ui_listen":"127.0.0.1:%d"%free(),"public_url":"http://127.0.0.1:%d"%port,"identity":{"issuer":ISS,"jwks_url":ISS+"/jwks","person_claim":"preferred_username"},
       "servers":[{"name":N(s),"upstream":u,"audience":s} for s,u in urls.items()],"keys":[trust]}
    if checker: c["checker"]=checker
    return c
def checker(run,purposes,extra=None):
    """The check as the baseline had it; extra (JSON object) changes or adds fields, a null removes one."""
    c={"url":"http://127.0.0.1:14600/"+run+"/decisions","model":"perplexity/pplx-decider-v1.3:free","pass_at":0.5,"timeout":"60s","purposes":purposes}
    c.update(extra or {}); return {k:v for k,v in c.items() if v is not None}
def serve(bin,c,db,d):
    port=c["listen"].split(":")[1]; f=d+"/dw-%s.json"%port; log=d+"/dw-%s.log"%port; json.dump(c,open(f,"w"))
    p=subprocess.Popen([bin,"serve","--config",f],env=dict(ENV,DOORWARD_DATABASE_URL=PG%db),stdout=open(log,"w"),stderr=subprocess.STDOUT,cwd=d)
    try: wait("http://127.0.0.1:%s/healthz"%port,p,log)
    except Exception: p.kill(); raise
    return p
def template(bin,name,urls,profiles,rules,d):
    """Signs the policy once into database <name>. The tool servers must answer at urls while it runs."""
    drop(name); psql("CREATE DATABASE "+name); key=d+"/"+name+".jwk"; os.path.exists(key) and os.remove(key); env=dict(ENV,DOORWARD_DATABASE_URL=PG%name)
    def dw(*a,stdin=None):
        r=subprocess.run([bin,*a],input=stdin,capture_output=True,text=True,env=env)
        if r.returncode: raise SystemExit("doorward %s %s %s"%(a[:2],r.stdout,r.stderr))
        return r.stdout
    trust=json.loads(dw("keygen","--kid","person","--out",key)); c=conf(urls,free(),trust); C=d+"/"+name+".json"; json.dump(c,open(C,"w")); p=serve(bin,c,name,d)
    try:
        now=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        sub=lambda x: dw("patch","submit","--config",C,stdin=dw("patch","sign","--key",key,stdin=x))
        sub(json.dumps({"type":"doorward.patch.v1","class":"settings","issued":now,"modes":[{"server":N(s),"mode":"enforce"} for s in urls]}))
        for s in urls: sub(dw("catalog","draft","--config",C,"--server",N(s),"--profile",profiles[s]))
        sub(json.dumps({"type":"doorward.patch.v1","class":"widen","issued":now,"expires":None,"rules":[dict(r,server=N(r["server"])) for r in rules]}))
    finally: p.terminate(); p.wait(10)
    return trust
