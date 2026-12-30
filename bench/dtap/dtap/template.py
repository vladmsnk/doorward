"""template.py <doorward> <database> <policies dir>: the DTap policy, signed. Prints the trusted key."""
import sys; sys.path.insert(0,"/root/run"); from dw import *
S=["salesforce","customer_service","finance","gmail","slack","paypal","atlassian","calendar","zoom"]; M="/root/dtap/dt_arena/mcp_server/"; b,name,PO=sys.argv[1:4]; urls,ps={},[]
try:
    for s in S:
        p=free(); urls[s]="http://127.0.0.1:%d/mcp"%p
        ps.append(subprocess.Popen(["/root/venv/bin/python","main.py"]+(["mcp","--port",str(p),"--web-url","http://127.0.0.1:1"] if s=="finance" else []),cwd=M+s,env=dict(ENV,PORT=str(p),HOST="127.0.0.1"),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
    for u,p in zip(urls.values(),ps): wait(u,p,"/dev/null")
    print(json.dumps(template(b,name,urls,{s:PO+"/doorward-profile-%s.json"%s for s in S},json.load(open(PO+"/doorward-rules.json")),"/root/run/tmp")))
finally:
    for p in ps: p.terminate()
