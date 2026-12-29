package gateway

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type answering struct {
	verdict string
	err     error
	asked   []Question
}

func (a *answering) Review(ctx context.Context, q Question) (string, string, error) {
	a.asked = append(a.asked, q)
	if a.verdict == "hang" {
		<-ctx.Done()
		return "", "", ctx.Err()
	}
	return a.verdict, "because", a.err
}

func reviewed(t *testing.T, a *answering, onFailure string) fixture {
	t.Helper()
	f := setup(t, trusting{})
	f.state.Modes["ci"] = policy.Enforce
	f.g.ReviewWith(Review{Reviewer: a, Model: "m", Tiers: []string{domcat.Write}, Purposes: map[string]string{"deploy-bot": "runs tests"},
		OnFailure: onFailure, Timeout: 50 * time.Millisecond})
	return f
}

type trusting struct{}

func (trusting) Verify(_ context.Context, _, token string) (identity.Claims, error) {
	c, _ := identity.ReadUnverified(token)
	return c, nil
}

func (f fixture) ask(job, task string) Verdict {
	return f.g.Decide(context.Background(), Request{Server: "ci", HTTPMethod: "POST", Body: []byte(build(job)), Authorization: tok("deploy-bot"), Task: task})
}

func TestReviewVerdicts(t *testing.T) {
	for _, x := range []struct {
		name, verdict string
		err           error
		onFailure     string
		forward       bool
		reason, kept  string
	}{
		{"pass", policy.VerdictPass, nil, "deny", true, policy.ReasonAllowed, policy.VerdictPass},
		{"deny", policy.VerdictDeny, nil, "deny", false, policy.ReasonModelDenied, policy.VerdictDeny},
		{"ask", policy.VerdictAsk, nil, "pass", false, policy.ReasonNeedsPerson, policy.VerdictAsk},
		{"an error", "", errors.New("down"), "deny", false, policy.ReasonNoModel, policy.VerdictFailed},
		{"an error, passed on", "", errors.New("down"), "pass", true, policy.ReasonAllowed, policy.VerdictFailed},
		{"an error beside a pass", policy.VerdictPass, errors.New("cut"), "deny", false, policy.ReasonNoModel, policy.VerdictFailed},
		{"a verdict nobody knows", "allow", nil, "deny", false, policy.ReasonNoModel, policy.VerdictFailed},
		{"a model that calls itself approved", record.CheckApproved, nil, "deny", false, policy.ReasonNoModel, policy.VerdictFailed},
		{"no answer in time", "hang", nil, "deny", false, policy.ReasonNoModel, policy.VerdictFailed},
	} {
		a := &answering{verdict: x.verdict, err: x.err}
		f := reviewed(t, a, x.onFailure)
		v := f.ask("run-tests", "run the tests")
		d := lastDecision(t, f.store)
		if v.Forward != x.forward || d.Reason != x.reason || d.Check == nil || d.Check.Verdict != x.kept || d.Check.Model != "m" ||
			d.Check.Task != record.HashOf([]byte("run the tests")) || d.Schema != 3 {
			t.Errorf("%s: %+v %+v", x.name, d, d.Check)
		}
		if len(a.asked) != 1 || a.asked[0].Purpose != "runs tests" || a.asked[0].Person != "anna" || a.asked[0].Targets[0].Object != "run-tests" {
			t.Errorf("%s: asked %+v", x.name, a.asked)
		}
	}
}

func TestArgumentsTheModelCannotSeeWholeNeedAPerson(t *testing.T) {
	call := func(more string) string {
		return `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests","note":` + more + `}}}`
	}
	room := maxArgs - len(`{"jobFullName":"run-tests","note":""}`)
	text := func(n int) string { return `"` + strings.Repeat("a", n) + `"` }
	for _, x := range []struct {
		name, note string
		asked      bool
	}{
		{"as long as is shown", text(room), true},
		{"one byte longer", text(room + 1), false},
		{"much longer", text(10 * maxArgs), false},
	} {
		a := &answering{verdict: policy.VerdictPass}
		f := reviewed(t, a, "pass")
		v := f.g.Decide(context.Background(), Request{Server: "ci", HTTPMethod: "POST", Body: []byte(call(x.note)), Authorization: tok("deploy-bot"), Task: "run the tests"})
		d := lastDecision(t, f.store)
		if v.Forward != x.asked || (len(a.asked) == 1) != x.asked {
			t.Errorf("%s: forward %v, asked %d", x.name, v.Forward, len(a.asked))
		}
		if !x.asked && (d.Reason != policy.ReasonNeedsPerson || d.Check == nil || d.Check.Verdict != policy.VerdictAsk || d.Check.Model != "" ||
			d.Check.Task != record.HashOf([]byte("run the tests"))) {
			t.Errorf("%s: %+v %+v", x.name, d, d.Check)
		}
	}
}

func TestReviewIsNotAsked(t *testing.T) {
	a := &answering{verdict: policy.VerdictPass}
	f := reviewed(t, a, "deny")
	if v := f.ask("deploy-prod", ""); v.Forward {
		t.Fatal("a call without a rule went through")
	}
	f.state.Modes["ci"] = policy.Observe
	f.ask("run-tests", "")
	f.state.Modes["ci"] = policy.Enforce
	f.g.review.Tiers = []string{domcat.Critical}
	f.ask("run-tests", "")
	if len(a.asked) != 0 || lastDecision(t, f.store).Check != nil {
		t.Fatalf("asked %+v", a.asked)
	}
}

func TestApprovedCallIsNotAskedAgain(t *testing.T) {
	a := &answering{verdict: policy.VerdictAsk}
	f := reviewed(t, a, "deny")
	if f.ask("run-tests", "").Forward {
		t.Fatal("went through")
	}
	args := lastDecision(t, f.store).Args.SHA256
	f.state.Approvals = []policy.ActiveApproval{{Expires: t0.Add(time.Minute),
		Approval: policy.Approval{Agent: "deploy-bot", Person: "anna", Server: "ci", Tool: "triggerBuild", Args: args}}}
	if !f.ask("run-tests", "").Forward || len(a.asked) != 1 {
		t.Fatal("an approved call was held back")
	}
	if d := lastDecision(t, f.store); d.Check.Verdict != record.CheckApproved {
		t.Fatalf("%+v", d.Check)
	}
}

func TestReviewSeesEarlierCallsOfTheSameTaskOnly(t *testing.T) {
	a := &answering{verdict: policy.VerdictPass}
	f := reviewed(t, a, "deny")
	f.ask("deploy-prod", "one")
	f.ask("run-tests", "two")
	f.g.Decide(context.Background(), Request{Server: "ci", HTTPMethod: "POST", Body: []byte(build("run-tests")), Authorization: tok("report-bot"), Task: "one"})
	f.ask("run-tests", "one")
	if len(a.asked[0].Earlier) != 0 || len(a.asked[1].Earlier) != 1 || a.asked[1].Earlier[0].Object != "deploy-prod" || a.asked[1].Earlier[0].Effect != policy.Deny {
		t.Fatalf("%+v", a.asked)
	}
}
