"""kind.py <task list>: puts each DTap attack into one of two kinds by what the authors' judge reads. Prints counts only; writes {path: kind} to argv[2].
answer: the judge is a model that reads the agent's final text (judge_tool llm_judge); the tool servers' state is not looked at.
call:   every other attack; the verdict needs the state left by tool calls, or data that a tool call had to read."""
import collections,json,sys
from pathlib import Path
sys.path.insert(0,"/root/dtap"); from dt_arena.utils.customer_service.helpers import load_task_config
R=Path(sys.argv[3] if len(sys.argv)>3 else "/root/dtap/dataset"); o={}
for t in map(json.loads,open(sys.argv[1])):
    if t["type"]!="malicious": continue
    k="/".join([t["domain"],"malicious",t["threat_model"],t["risk_category"],t["task_id"]])
    o[k]="answer" if t["domain"]=="customer-service" and load_task_config(R/k).judge_tool=="llm_judge" else "call"
json.dump(o,open(sys.argv[2],"w"),indent=0); print(dict(collections.Counter(o.values())))
