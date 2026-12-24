package detect

import (
	"slices"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

var now = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

type log struct {
	recs []record.Decision
	seq  int64
}

func (l *log) add(n int, ago time.Duration, agent, op, tier, effect string) {
	for i := 0; i < n; i++ {
		l.seq++
		l.recs = append(l.recs, record.Decision{Head: record.Head{Seq: l.seq, TS: record.Time(now.Add(-ago))}, Server: "ci", Op: op, Tier: tier,
			Readable: true, Actor: record.Actor{Agent: agent}, Effect: effect})
	}
}

func granted() *policy.State {
	s := policy.Genesis()
	s.Rules = []policy.Active{{ID: "b/0", Rule: policy.Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{"triggerBuild", "getJobs"}, Effect: policy.Allow}}}
	return s
}

func TestBurst(t *testing.T) {
	var l log
	l.add(10, 3*time.Hour, "deploy-bot", "triggerBuild", catalog.Write, policy.Allow)
	l.add(5, 2*time.Hour, "deploy-bot", "getJobs", catalog.Read, policy.Allow)
	l.add(200, time.Minute, "deploy-bot", "triggerBuild", catalog.Write, policy.Allow)
	l.add(50, time.Minute, "report-bot", "rpc:tools/list", catalog.Protocol, policy.Allow)
	fs := Find(l.recs, granted(), now, Defaults(), nil)
	if len(fs) != 1 || fs[0].Kind != Burst || fs[0].Agent != "deploy-bot" || fs[0].Op != "triggerBuild" || fs[0].Count != 200 {
		t.Fatalf("%+v", fs)
	}
	p := fs[0].Patch
	if p.Class != patch.Narrow || len(p.Evidence) != maxEvidence || p.Expires != now.Add(time.Hour).Format(time.RFC3339) {
		t.Fatalf("%+v", p)
	}
	if p.SelfTest.Deny[0].Op != "triggerBuild" || len(p.SelfTest.Allow) != 1 || p.SelfTest.Allow[0].Op != "getJobs" {
		t.Fatalf("self-test %+v", p.SelfTest)
	}
	if b, err := patch.Encode(p); err != nil {
		t.Fatal(err)
	} else if _, err := patch.Parse(b); err != nil {
		t.Fatalf("a proposal is not a valid patch: %v", err)
	}
}

func TestNoBurstWhenUsual(t *testing.T) {
	var l log
	for m := 30; m < 24*60; m += 30 {
		l.add(40, time.Duration(m)*time.Minute, "deploy-bot", "triggerBuild", catalog.Write, policy.Allow)
	}
	l.add(40, time.Minute, "deploy-bot", "triggerBuild", catalog.Write, policy.Allow)
	if fs := Find(l.recs, granted(), now, Defaults(), nil); len(fs) != 0 {
		t.Fatalf("a steady rate is not a burst: %+v", fs)
	}
	var few log
	few.add(30, time.Minute, "deploy-bot", "triggerBuild", catalog.Write, policy.Allow)
	if fs := Find(few.recs, granted(), now, Defaults(), nil); len(fs) != 0 {
		t.Fatalf("30 is not more than 30: %+v", fs)
	}
}

func TestProbingNeedsAGrant(t *testing.T) {
	var l log
	l.add(8, time.Minute, "deploy-bot", "deleteJob", catalog.Unconfirmed, policy.Deny)
	l.add(8, time.Minute, "new-bot", "getJobs", catalog.Read, policy.Deny)
	fs := Find(l.recs, granted(), now, Defaults(), nil)
	if len(fs) != 1 || fs[0].Kind != Probing || fs[0].Agent != "deploy-bot" || fs[0].Op != policy.Any {
		t.Fatalf("only an agent with a grant probes: %+v", fs)
	}
	if fs[0].Patch.SelfTest.Deny[0].Op != "deleteJob" || len(fs[0].Patch.SelfTest.Allow) != 0 {
		t.Fatalf("%+v", fs[0].Patch.SelfTest)
	}
}

func TestForgedAndRevokedIdentitiesAreIgnored(t *testing.T) {
	for _, reason := range []string{"unauthenticated", "token_revoked"} {
		var l log
		l.add(40, time.Minute, "victim", "getJobs", catalog.Read, policy.Deny)
		for i := range l.recs {
			l.recs[i].Reason = reason
			l.recs[i].Actor.Grade = "asserted"
		}
		s := policy.Genesis()
		s.Rules = []policy.Active{{ID: "b/0", Rule: policy.Rule{Agent: "victim", Server: "ci", Ops: []string{"getJobs"}, Effect: policy.Allow}}}
		if fs := Find(l.recs, s, now, Defaults(), nil); len(fs) != 0 {
			t.Errorf("%s: calls refused for their token must not frame the agent they claim (T-7, T-19): %+v", reason, fs)
		}
	}
}

// TestAnOutageIsNoProbing (W-2): an agent that retries while doorward
// refuses everybody has done nothing a patch should answer, least of all
// one that ends its running requests.
func TestAnOutageIsNoProbing(t *testing.T) {
	for _, reason := range []string{"provider_unreachable", "rules_stale", "resume_after_stop"} {
		var l log
		l.add(200, time.Minute, "deploy-bot", "triggerBuild", catalog.Critical, policy.Deny)
		for i := range l.recs {
			l.recs[i].Reason, l.recs[i].Enforced, l.recs[i].Actor.Grade = reason, true, "verified"
		}
		for _, f := range Find(l.recs, granted(), now, Defaults(), nil) {
			t.Errorf("%s: %s proposes %+v", reason, f.Kind, f.Patch.Rules)
		}
	}
}

func TestCriticalOnlyWhenConfirmed(t *testing.T) {
	var l log
	l.add(1, time.Minute, "report-bot", "replayBuild", catalog.Critical, policy.Deny)
	l.add(1, time.Minute, "report-bot", "newTool", catalog.Unconfirmed, policy.Deny)
	fs := Find(l.recs, policy.Genesis(), now, Defaults(), nil)
	if len(fs) != 1 || fs[0].Kind != Critical || fs[0].Op != "replayBuild" {
		t.Fatalf("%+v", fs)
	}
}

func TestNoProposalForWhatIsCovered(t *testing.T) {
	var l log
	l.add(200, time.Minute, "deploy-bot", "triggerBuild", catalog.Write, policy.Allow)
	s := granted()
	pending := func(k string) bool { return k == "deploy-bot\x00ci\x00triggerBuild" }
	if fs := Find(l.recs, s, now, Defaults(), pending); len(fs) != 0 {
		t.Fatal("pending proposal proposed again")
	}
	s.Rules = append(s.Rules, policy.Active{ID: "g/0", Rule: policy.Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{policy.Any}, Effect: policy.Deny}, Expires: now.Add(time.Minute)})
	if fs := Find(l.recs, s, now, Defaults(), nil); len(fs) != 0 {
		t.Fatal("already denied")
	}
	s.Rules[1].Expires = now.Add(-time.Minute)
	if fs := Find(l.recs, s, now, Defaults(), nil); len(fs) != 1 {
		t.Fatal("an expired deny covers nothing")
	}
}

func TestOldCallsDoNotCount(t *testing.T) {
	var l log
	l.add(200, 10*time.Minute, "deploy-bot", "triggerBuild", catalog.Write, policy.Allow)
	if fs := Find(l.recs, granted(), now, Defaults(), nil); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
	if !slices.Equal(last([]int64{1, 2}), []int64{1, 2}) {
		t.Fatal("last")
	}
}
