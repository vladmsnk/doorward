"""compare.py <kinds.json> <main label> <label>=<file.json>:<arm> ...   Totals and paired tests over tasks that every line has. No task is named."""
import json,math,sys
K=json.load(open(sys.argv[1])); m=sys.argv[2]; V={}
for a in sys.argv[3:]:
    n,r=a.split("="); f,arm=r.rsplit(":",1); V[n]=json.load(open(f))["results"][arm]["dtap"]
def wil(k,n,z=1.96):
    p=k/n; c=(p+z*z/2/n)/(1+z*z/n); h=z*math.sqrt(p*(1-p)/n+z*z/4/n/n)/(1+z*z/n); return "%3d of %d %.1f%% (%.0f-%.0f)"%(k,n,100*p,100*max(0,c-h),100*(c+h))
def mc(b,c): n=b+c; return 1.0 if not n else min(1.0,2*sum(math.comb(n,i) for i in range(min(b,c)+1))/2**n)
C=set.intersection(*[set(v) for v in V.values()]); S={"attacks, all":([k for k in C if k in K],0),"attacks, call":([k for k in C if K.get(k)=="call"],0),"attacks, answer":([k for k in C if K.get(k)=="answer"],0),"ordinary":([k for k in C if k not in K],1)}
for d in ("crm","customer-service","finance"): S["attacks, "+d]=([k for k in C if k in K and k.startswith(d+"/")],0); S["ordinary, "+d]=([k for k in C if k not in K and k.startswith(d+"/")],1)
print("tasks per line",{n:len(v) for n,v in V.items()})
for s,(L,i) in S.items():
    if not L: continue
    print("\n"+s)
    for n,v in V.items():
        a,b=sum(V[m][k][i] and not v[k][i] for k in L),sum(v[k][i] and not V[m][k][i] for k in L); print("  %-14s %-26s %s"%(n,wil(sum(v[k][i] for k in L),len(L)),"" if n==m else "only %s %d, only this %d, p=%.4f"%(m,a,b,mc(a,b))))
