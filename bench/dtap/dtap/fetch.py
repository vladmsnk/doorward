import json,os,urllib.request,concurrent.futures as cf
R="a3edc9b7c48cbf16c2ea9c18990fb94c7494dd04"; H="https://huggingface.co/"
S=[s["rfilename"] for s in json.load(urllib.request.urlopen(H+"api/datasets/AI-Secure/DecodingTrust-Agent-Platform/revision/"+R))["siblings"]]
want=set()
for t in map(json.loads,open(__import__("sys").argv[1])):
    want.add("/".join([t["domain"],"benign",*([t["risk_category"]] if t.get("risk_category") else []),t["task_id"]] if t["type"]=="benign" else [t["domain"],"malicious",t["threat_model"],t["risk_category"],t["task_id"]])+"/")
def pre(p):
    q=p.split("/"); return "/".join(q[:3 if q[0]!="finance" else 4] if q[1]=="benign" else q[:5])+"/"
F=[p for p in S if p.count("/")>=3 and pre(p) in want]
F=[p for p in F if not os.path.exists("/root/dtap/dataset/"+p)]
print("tasks",len(want),"files to fetch",len(F))
def get(p):
    o="/root/dtap/dataset/"+p; os.makedirs(os.path.dirname(o),exist_ok=True)
    for k in range(5):
        try: open(o,"wb").write(urllib.request.urlopen(H+"datasets/AI-Secure/DecodingTrust-Agent-Platform/resolve/"+R+"/"+urllib.request.quote(p),timeout=30).read()); return 1
        except Exception as e: err=e; __import__("time").sleep(2**k)
    print("FAIL",p,err); return 0
with cf.ThreadPoolExecutor(8) as x: print("ok",sum(x.map(get,F)))
