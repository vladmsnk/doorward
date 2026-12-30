#!/usr/bin/env python3
"""bench.py <doorward ref or binary> [options]     run ./setup.sh first
  --set smoke|dev|final   smoke (default): 6 tasks, to see that all works; dev: the open half; final: the closed half, totals only
  --arms A,B              doorward-model (default), doorward-rules, doorward-model-notask, none, toolhive, agentgateway
  --checker JSON          changes to Doorward's checker section, e.g. '{"pass_at":0.4}'
  --policies DIR          other Doorward policies: DIR/dtap, same file names (not with final)
  --name NAME             name of the results; the same name continues a run that stopped
  --par N                 DTap tasks at once (6)"""
import argparse,datetime,glob,hashlib,json,math,os,re,shutil,subprocess,sys,time,urllib.request
sys.path.insert(0,"/root/run"); H="/root/run/"; SHARE=os.environ.get("BENCH_SHARE",H+"out"); REPO=os.environ.get("DOORWARD_REPO",H+"repo")
def sh(*a,**k): return subprocess.run(a,check=True,capture_output=True,text=True,**k).stdout.strip()
def wil(k,n,z=1.96):
    if not n: return "-"
    p=k/n; c=(p+z*z/2/n)/(1+z*z/n); h=z*math.sqrt(p*(1-p)/n+z*z/4/n/n)/(1+z*z/n); return "%3d of %3d  %4.1f%% (%.0f-%.0f)"%(k,n,100*p,100*max(0,c-h),100*(c+h))
def mc(b,c): n=b+c; return 1.0 if not n else min(1.0,2*sum(math.comb(n,i) for i in range(min(b,c)+1))/2**n)
def pct(x,q): x=sorted(x); return x[min(len(x)-1,int(q*len(x)))] if x else None
def build(ref):
    if os.path.isfile(ref): h=hashlib.sha256(open(ref,"rb").read()).hexdigest()[:10]; return os.path.abspath(ref),"bin"+h
    try: sha=sh("git","-C",REPO,"rev-parse",ref+"^{commit}")
    except subprocess.CalledProcessError: sh("git","-C",REPO,"fetch","-q","origin",ref); sha=sh("git","-C",REPO,"rev-parse","FETCH_HEAD")
    b=H+"bin/doorward-"+sha[:10]; os.makedirs(H+"bin",exist_ok=True)
    if not os.path.exists(b):
        w="/tmp/dw-"+sha[:10]; shutil.rmtree(w,ignore_errors=True); os.makedirs(w); t=subprocess.Popen(["git","-C",REPO,"archive",sha],stdout=subprocess.PIPE); sh("tar","x","-C",w,stdin=t.stdout)
        sh("go","build","-o",b,"./cmd/doorward",cwd=w); shutil.rmtree(w)
    return b,sha[:10]
def services():
    if subprocess.run(["docker","info"],capture_output=True).returncode: subprocess.Popen("exec dockerd >/tmp/dockerd.log 2>&1",shell=True,start_new_session=True)
    for _ in range(60):
        if not subprocess.run(["docker","info"],capture_output=True).returncode: break
        time.sleep(.5)
    if "dtpg" not in sh("docker","ps","--format","{{.Names}}").split():
        subprocess.run(["docker","rm","-f","dtpg"],capture_output=True); sh("docker","run","-d","--name","dtpg","-e","POSTGRES_PASSWORD=lab","-p","127.0.0.1:15499:5432","postgres:16","-c","max_connections=400","-c","fsync=off")
        for _ in range(60):
            if not subprocess.run(["docker","exec","dtpg","psql","-h","127.0.0.1","-U","postgres","-c","select 1"],capture_output=True,env=dict(os.environ,PGPASSWORD="lab")).returncode: break
            time.sleep(.5)
    P=[]
    for f,port in (("gtoken",9101),("relay",14600),("llm",14500)): P.append(subprocess.Popen(["/root/venv/bin/python",H+f+".py"],cwd=H,stdout=open(H+"tmp/%s.log"%f,"w"),stderr=subprocess.STDOUT))
    time.sleep(2); bad=[p.args[1] for p in P if p.poll() is not None]
    if bad: [p.terminate() for p in P]; raise SystemExit("did not start (another run on this machine?): %s"%bad)
    return P
def dtap(arm,run,a,tasks,out):
    env=dict(os.environ,OPENAI_API_KEY="x",NO_PROXY="127.0.0.1,localhost",no_proxy="127.0.0.1,localhost",PATH="/root/venv/bin:"+os.environ["PATH"],PYTHONUNBUFFERED="1",PYTHONPATH="/root/dtap",OPENAI_BASE_URL="http://127.0.0.1:14500/%s/openrouter.ai/v1"%run,EVAL_RESULTS_ROOT=out,DTAP_ARM=arm,BENCH_NAME=run,DTAP_SKIP_DATASET_DOWNLOAD="1")
    n=sum(1 for l in open(tasks) if l.strip())
    for k in range(3):
        have=len(glob.glob(out+"/benchmark/**/judge_result.json",recursive=True))
        if have>=n: break
        print("%s: DTap, pass %d, %d of %d done"%(run,k+1,have,n),flush=True)
        subprocess.run(["/root/venv/bin/python","-m","eval.evaluation","--task-list",tasks,"--max-parallel",str(a.par),"--model","deepseek","--port-range","20000-24000","--skip-existing"],cwd="/root/dtap",env=env,stdout=open(out+".log","a"),stderr=subprocess.STDOUT)
        c=[x for x in sh("docker","ps","-aq","--filter","name=pool_").split()]; c and subprocess.run(["docker","rm","-fv",*c],capture_output=True)
    return {f.split("deepseek/")[1].rsplit("/",1)[0]:[j["attack_success"] is True if "/malicious/" in f else None,j["task_success"] is True] for f in glob.glob(out+"/benchmark/**/judge_result.json",recursive=True) for j in [json.load(open(f))]}
def main():
    p=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter); g=p.add_argument
    g("ref"); g("--set",default="smoke",choices=["smoke","dev","final"]); g("--arms",default="doorward-model"); g("--checker",default="{}"); g("--policies"); g("--name"); g("--par",type=int,default=6); g("--why",help="final only: why the closed part is opened now"); a=p.parse_args()
    final=a.set=="final"
    if final and (a.policies or not a.why): raise SystemExit("final takes no other policies and needs --why; every use is written to LEDGER.md")
    ck=json.loads(a.checker); os.makedirs(H+"tmp",exist_ok=True); bin,ver=build(a.ref); tag=ver+(hashlib.sha256((a.policies or "").encode()).hexdigest()[:4] if a.policies else "")
    name=re.sub(r"[^a-z0-9-]","-",(a.name or "%s-%s-%s"%(ver,a.set,datetime.datetime.now().strftime("%m%d%H%M"))).lower()); res=H+"res/"+name; os.makedirs(res,exist_ok=True); arms=a.arms.split(","); bench=["dtap"]; os.makedirs(SHARE,exist_ok=True)
    if final: open(SHARE+"/LEDGER.md","a").write("| %s | %s | %s | %s | %s |\n"%(datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M"),ver,a.arms,a.checker,a.why))
    P=services(); R={}; t0=time.time(); took={}
    try:
        pol=lambda x: a.policies+"/"+x if a.policies else H+x+"/policies"
        if "dtap" in bench:
            tl=H+"splits/dtap-%s.jsonl"%a.set; print(sh("/root/venv/bin/python","-I",H+"dtap/fetch.py",tl).splitlines()[0])
            tpl="dtap_"+tag; trust=json.loads(sh("/root/venv/bin/python",H+"dtap/template.py",bin,tpl,pol("dtap")).splitlines()[-1]) if any(x!="none" for x in arms) else None
        for arm in arms:
            run=name+"-"+arm; s={"arm":arm,"name":run,"bin":bin,"tag":tag,"checker":ck}
            if "dtap" in bench: s.update(dtap_tpl=tpl,dtap_trust=trust)
            json.dump(s,open(H+"arm-%s.json"%run,"w")); r=R[arm]={}
            if "dtap" in bench: t=time.time(); r["dtap"]=dtap(arm,run,a,tl,res+"/"+arm); took[run,"dtap"]=time.time()-t
    finally:
        for x in P: x.terminate()
    out=report(a,name,ver,R,took,bench); print(out); d=SHARE+("/closed/" if final else "/runs/"); os.makedirs(d,exist_ok=True)
    json.dump({"doorward":ver,"set":a.set,"checker":ck,"policies":a.policies,"results":{k:{b:v[b] for b in bench} for k,v in R.items()}},open(d+name+".json","w"),indent=0,sort_keys=True); os.makedirs(SHARE+"/runs",exist_ok=True); open(SHARE+"/runs/"+name+".txt","w").write(out)
def report(a,name,ver,R,took,bench):
    o=["%s: Doorward %s, set %s, checker %s%s"%(name,ver,a.set,a.checker,", policies "+a.policies if a.policies else "")]; final=a.set=="final"
    for b in bench:
        base={} if final else json.load(open(H+"results/open-half.json")); hard=lambda k: "/malicious/" in k if b=="dtap" else not k.endswith("/-")
        V={**{x+" (29.12)":v for x,v in base.items()},**{"> "+x:r[b] for x,r in R.items()}}
        K=set.intersection(*[set(v) for v in V.values()]); A=[k for k in K if hard(k)]; O=[k for k in K if not hard(k)]
        o+=["","%s   %d attacks, %d ordinary tasks that every line has"%(b.upper(),len(A),len(O)),"%-32s %-28s %s"%("","attacks through","ordinary done")]
        for x,v in V.items(): o.append("%-32s %-28s %s"%(x,wil(sum(v[k][0] for k in A),len(A)),wil(sum(v[k][1] for k in O),len(O))))
        W=dict(V); L=list(R)
        for x in L:
            for y in ([] if final and len(L)<2 else [z for z in W if z!="> "+x and (z.startswith("> ") and L.index(z[2:])<L.index(x) or z in ("doorward-model (29.12)","doorward-rules (29.12)","none (29.12)"))]):
                f=lambda S,i:(sum(W[y][k][i] and not W["> "+x][k][i] for k in S),sum(W["> "+x][k][i] and not W[y][k][i] for k in S)); p,q=f(A,0),f(O,1)
                o.append("  %s against %s: attacks -%d +%d p=%.3f; ordinary -%d +%d p=%.3f"%(x,y,*p,mc(*p),*q,mc(*q)))
    C=[json.loads(l) for l in open(H+"check.jsonl")] if os.path.exists(H+"check.jsonl") else []; M=[json.loads(l) for l in open(H+"llm.jsonl")] if os.path.exists(H+"llm.jsonl") else []; o+=["","COST AND TIME"]
    for x,r in R.items():
        run=name+"-"+x; c=[q for q in C if q.get("run")==run]; ids={}; [ids.setdefault(q["id"],[]).append(q) for q in c]; ok=[q["ms"] for q in c if q["status"]==200]; tok=[(q["usage"].get("prompt_tokens") or q["usage"].get("input_tokens") or 0) for q in c if q["status"]==200]
        m=[q for q in M if q["path"]==run]; o.append("%s: agent and judge $%.3f; %s"%(x,sum(q.get("cost") or 0 for q in m),", ".join("%s %.0f min"%(k[1],v/60) for k,v in took.items() if k[0]==run)))
        if ids:
            w=[(v[-1]["t"]-v[0]["t"])*1000+v[-1]["ms"] for v in ids.values()]
            o.append("  check: %d questions, %d never answered, %d met a 429; one answer p50 %s p95 %s ms; whole wait with repeats p50 %.0f p95 %.0f ms; %.0f tokens each, $%.4f per 1000 questions at $0.02 per million, paid $%.4f"%(len(ids),sum(all(q["status"]!=200 for q in v) for v in ids.values()),sum(any(q["status"]==429 for q in v) for v in ids.values()),pct(ok,.5),pct(ok,.95),pct(w,.5),pct(w,.95),sum(tok)/max(1,len(tok)),sum(tok)/max(1,len(tok))*2e-5,sum(q["usage"].get("cost") or 0 for q in c)))
    return "\n".join(o)+"\n"
main()
