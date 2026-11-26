package patch

import (
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

func TestBaseline(t *testing.T) {
	rec := func(agent, op, object string) record.Decision {
		return record.Decision{Server: "jenkins", Op: op, Object: object, Readable: true, Tier: "write", Actor: record.Actor{Agent: agent}}
	}
	tiers := map[string]string{"getJobs": catalog.Read, "triggerBuild": catalog.Write, "replayBuild": catalog.Critical}
	tier := func(op string) (string, bool) {
		t, ok := tiers[op]
		if !ok {
			return catalog.Unconfirmed, false
		}
		return t, op == "triggerBuild"
	}
	recs := []record.Decision{
		rec("deploy-bot", "triggerBuild", "run-tests"), rec("deploy-bot", "triggerBuild", "deploy-staging"), rec("deploy-bot", "triggerBuild", "run-tests"),
		rec("deploy-bot", "getJobs", ""), rec("deploy-bot", "replayBuild", "run-tests"), rec("report-bot", "getJobs", ""),
		rec("report-bot", "newTool", ""), rec("report-bot", "triggerBuild", ""), {Server: "crm", Op: "getJobs", Readable: true, Actor: record.Actor{Agent: "x"}},
		{Server: "jenkins", Op: "rpc:tools/list", Tier: catalog.Protocol, Readable: true, Actor: record.Actor{Agent: "y"}},
	}
	p, leftOut := Baseline("jenkins", recs, tier, time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC))
	if len(leftOut) != 3 || leftOut[0] != "newTool" || leftOut[1] != "replayBuild" || leftOut[2] != "triggerBuild (call without an object)" {
		t.Fatalf("critical and unconfirmed operations must be left out: %v", leftOut)
	}
	want := []policy.Rule{
		{Agent: "deploy-bot", Server: "jenkins", Ops: []string{"getJobs"}, Effect: policy.Allow},
		{Agent: "deploy-bot", Server: "jenkins", Ops: []string{"triggerBuild"}, Objects: []string{"deploy-staging", "run-tests"}, Effect: policy.Allow},
		{Agent: "report-bot", Server: "jenkins", Ops: []string{"getJobs"}, Effect: policy.Allow},
	}
	if len(p.Rules) != len(want) {
		t.Fatalf("%+v", p.Rules)
	}
	for i := range want {
		if p.Rules[i].Agent != want[i].Agent || p.Rules[i].Ops[0] != want[i].Ops[0] || len(p.Rules[i].Objects) != len(want[i].Objects) {
			t.Fatalf("rule %d: %+v", i, p.Rules[i])
		}
	}
	b, err := Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b); err != nil {
		t.Fatalf("the draft is not a valid patch: %v", err)
	}
}
