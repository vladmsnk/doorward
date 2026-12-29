package patch

import (
	"cmp"
	"slices"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

func TestBaseline(t *testing.T) {
	rec := func(agent, op, object string) record.Decision {
		return record.Decision{Server: "ci", Op: op, Object: object, Readable: true, Tier: "write", Actor: record.Actor{Agent: agent}}
	}
	tiers := map[string]string{"getJobs": catalog.Read, "triggerBuild": catalog.Write, "replayBuild": catalog.Critical}
	operation := func(op string) policy.Operation {
		return policy.Operation{Tier: cmp.Or(tiers[op], catalog.Unconfirmed), HasObject: op == "triggerBuild"}
	}
	recs := []record.Decision{
		rec("deploy-bot", "triggerBuild", "run-tests"), rec("deploy-bot", "triggerBuild", "deploy-staging"), rec("deploy-bot", "triggerBuild", "run-tests"),
		rec("deploy-bot", "getJobs", ""), rec("deploy-bot", "replayBuild", "run-tests"), rec("report-bot", "getJobs", ""),
		rec("report-bot", "newTool", ""), rec("report-bot", "triggerBuild", ""), {Server: "crm", Op: "getJobs", Readable: true, Actor: record.Actor{Agent: "x"}},
		{Server: "ci", Op: "rpc:tools/list", Tier: catalog.Protocol, Readable: true, Actor: record.Actor{Agent: "y"}},
	}
	p, leftOut := Baseline("ci", recs, operation, time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC))
	if len(leftOut) != 3 || leftOut[0] != "newTool" || leftOut[1] != "replayBuild" || leftOut[2] != "triggerBuild (call without an object)" {
		t.Fatalf("critical and unconfirmed operations must be left out: %v", leftOut)
	}
	want := []policy.Rule{
		{Agent: "deploy-bot", Server: "ci", Ops: []string{"getJobs"}, Effect: policy.Allow},
		{Agent: "deploy-bot", Server: "ci", Ops: []string{"triggerBuild"}, Objects: []string{"deploy-staging", "run-tests"}, Effect: policy.Allow},
		{Agent: "report-bot", Server: "ci", Ops: []string{"getJobs"}, Effect: policy.Allow},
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

func TestWithdraw(t *testing.T) {
	now := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	p := Withdraw("deploy-bot", []string{"doorward", "ci"}, now)
	if err := p.validate(); err != nil || p.Class != Narrow || p.Expires != "" || len(p.Rules) != 2 {
		t.Fatalf("%v %+v", err, p)
	}
	s := &policy.State{Modes: map[string]string{"ci": policy.Enforce}}
	for _, r := range append([]policy.Rule{{Agent: policy.Any, Server: "ci", Ops: []string{policy.Any}, Effect: policy.Allow}}, p.Rules...) {
		s.Rules = append(s.Rules, policy.Active{Rule: r})
	}
	for _, x := range []struct {
		agent, op, tier, want string
	}{
		{"deploy-bot", "getJobs", catalog.Read, policy.Deny},
		{"deploy-bot", "rpc:stream", catalog.Protocol, policy.Deny},
		{"deploy-bot", "rpc:tools/list", catalog.Protocol, policy.Allow},
		{"report-bot", "getJobs", catalog.Read, policy.Allow},
	} {
		if d := policy.Decide(policy.Call{Agent: x.agent, Server: "ci", Target: catalog.Target{Op: x.op, Tier: x.tier}, Readable: true, ArgsExact: true, Grade: identity.GradeVerified}, s, now); d.Effect != x.want {
			t.Errorf("%s %s: %+v", x.agent, x.op, d)
		}
	}
}

func TestRefusals(t *testing.T) {
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	rec := func(agent, op, object, grade string) record.Decision {
		return record.Decision{Head: record.Head{TS: "2026-12-27T00:00:00.000Z"}, Server: "ci", Op: op, Object: object, Readable: true, Tier: "unconfirmed",
			Actor: record.Actor{Agent: agent, Grade: grade}}
	}
	operation := func(op string) policy.Operation {
		return policy.Operation{Tier: catalog.Write, HasObject: op == "triggerBuild"}
	}
	grant := func(ops, objects []string, expires time.Time) policy.Active {
		return policy.Active{Expires: expires, Rule: policy.Rule{Agent: "bot", Server: "ci", Ops: ops, Objects: objects, Effect: policy.Allow}}
	}
	s := policy.Genesis()
	s.Rules = []policy.Active{grant([]string{"getJobs"}, nil, time.Time{}), grant([]string{"triggerBuild"}, []string{"tests"}, time.Time{}),
		grant([]string{"getLog"}, nil, now.Add(-time.Hour))}
	refusedToken := rec("bot", "getJobs", "", identity.GradeAsserted)
	refusedToken.Reason = record.ReasonUnauthenticated
	protocol := rec("bot", "rpc:tools/list", "", identity.GradeVerified)
	protocol.Tier = catalog.Protocol
	elsewhere := rec("bot", "getLog", "", identity.GradeVerified)
	elsewhere.Server = "crm"
	unreadable := rec("bot", "", "", identity.GradeVerified)
	unreadable.Readable = false
	verified := identity.GradeVerified
	calls, got := Refusals(s, "ci", []record.Decision{
		rec("bot", "getJobs", "", verified), rec("bot", "triggerBuild", "tests", verified),
		rec("bot", "triggerBuild", "prod", verified), rec("bot", "triggerBuild", "prod", verified),
		rec("bot", "triggerBuild", "", verified), rec("bot", "getLog", "", verified), rec("bot", "getJobs", "", identity.GradeAsserted),
		rec("other", "getJobs", "", verified), unreadable, refusedToken, protocol, elsewhere,
	}, operation, now)
	want := []Refusal{
		{"bot", "triggerBuild", "prod", policy.ReasonNotAllowed, 2, "2026-12-27T00:00:00.000Z"},
		{"bot", "", "", "unreadable", 1, "2026-12-27T00:00:00.000Z"},
		{"bot", "getJobs", "", "identity_not_verified", 1, "2026-12-27T00:00:00.000Z"},
		{"bot", "getLog", "", policy.ReasonNotAllowed, 1, "2026-12-27T00:00:00.000Z"},
		{"bot", "triggerBuild", "", ReasonObjectUnknown, 1, "2026-12-27T00:00:00.000Z"},
		{"other", "getJobs", "", policy.ReasonNotAllowed, 1, "2026-12-27T00:00:00.000Z"},
	}
	if calls != 9 || !slices.Equal(got, want) {
		t.Fatalf("%d calls\n%+v", calls, got)
	}
	if s.Mode("ci") != policy.Observe {
		t.Fatal("looking ahead changed the rule set")
	}
}

func TestDraftsAreValidPatches(t *testing.T) {
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	for _, p := range []Patch{Grant([]policy.Rule{{Agent: "bot", Server: "ci", Ops: []string{"a", "b"}, Objects: []string{"x,y"}, Effect: policy.Allow}}, now, now.Add(time.Hour)), EnforceMode("ci", now)} {
		if err := p.validate(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
}
