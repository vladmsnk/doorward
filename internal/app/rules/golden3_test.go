package rules

import (
	"context"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// TestGoldenCheckedJournal writes spec/examples/journal-checked.jsonl: the
// schema 3 decisions, one for each verdict and one that does two things,
// and an approval, and outcomes with a finding, for both verifiers to check.
func TestGoldenCheckedJournal(t *testing.T) {
	g, ctx := setup(t), context.Background()
	g.config.Trust[0].Classes = append(g.config.Trust[0].Classes, patch.Approve)
	cat, _ := catalog.Load(ctx, g.j)
	r, err := Load(ctx, g.j, cat, g.props, g.config, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	g.r = r
	args := &record.Args{Shape: map[string]any{"jobFullName": "string"}, SHA256: record.HashOf([]byte("args"))}
	decide := func(effect, reason string, change func(*record.Decision)) {
		d := &record.Decision{Attempt: "0000000000000001", Server: "ci", Method: "tools/call", Op: "triggerBuild", Object: "run-tests", Tier: "write", Readable: true,
			Actor: record.Actor{Agent: "deploy-bot", Principal: "anna", Grade: "verified"}, Args: args, Rules: g.r.Current().Version,
			Effect: effect, Reason: reason, Enforced: true, Forwarded: effect == policy.Allow}
		change(d)
		if err := g.j.Append(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	verdict := func(v, why string) func(*record.Decision) {
		return func(d *record.Decision) {
			d.Check = &record.Check{Verdict: v, Model: "example-model", Reason: why, Task: record.HashOf([]byte("run the tests")), MS: 900}
		}
	}
	decide(policy.Allow, policy.ReasonAllowed, verdict(policy.VerdictPass, "The task asks for it."))
	decide(policy.Deny, policy.ReasonModelDenied, verdict(policy.VerdictDeny, "The task names another job."))
	decide(policy.Deny, policy.ReasonNeedsPerson, verdict(policy.VerdictAsk, "Nothing shows that the tests passed."))
	decide(policy.Deny, policy.ReasonNoModel, verdict(policy.VerdictFailed, ""))
	yes := patch.Patch{Type: patch.Type, Class: patch.Approve, Issued: t0.Format(time.RFC3339), Expires: t0.Add(time.Minute).Format(time.RFC3339),
		Approve: []policy.Approval{{Agent: "deploy-bot", Person: "anna", Server: "ci", Tool: "triggerBuild", Args: args.SHA256}}}
	if res, err := g.r.Submit(ctx, signed(t, yes, "anna", g.anna)); err != nil || res.Status != StatusAccepted {
		t.Fatalf("%v %+v", err, res)
	}
	decide(policy.Allow, policy.ReasonAllowed, func(d *record.Decision) { d.Check = &record.Check{Verdict: record.CheckApproved} })
	decide(policy.Deny, policy.ReasonNotAllowed, func(d *record.Decision) {
		d.Targets = []record.Target{{Op: "copy", Object: "eng/a", Tier: "write"}, {Op: "copy", Object: "ops/a", Tier: "write"}}
	})
	for _, a := range []*record.Answer{{Effect: record.AnswerPassed, Things: 3},
		{Effect: record.AnswerWithheld, Reason: record.AnswerNotAllowed, Things: 2, Op: "getJobs", Object: "pay/deploy"}} {
		if err := g.j.Append(ctx, &record.Outcome{Attempt: "0000000000000001", Status: "ok", HTTP: 200, MS: 12, Answer: a}); err != nil {
			t.Fatal(err)
		}
	}
	golden(t, g, "journal-checked.jsonl")
}
