package rules

import (
	"bytes"
	"context"
	"flag"
	"os"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

var update = flag.Bool("update", false, "rewrite golden files")

// TestGoldenJournal writes spec/examples/journal-patches.jsonl: trust,
// patches of every class and decisions under each rule set version, with
// fixed keys and time, for both verifiers to check.
func TestGoldenJournal(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	at := t0.Format(time.RFC3339)
	decide := func(op string) {
		_ = g.j.Append(ctx, &record.Decision{Attempt: "0000000000000001", Server: "ci", Method: "tools/call", Op: op, Tier: "unconfirmed", Readable: true,
			Actor: record.Actor{Agent: "deploy-bot", Grade: "asserted"}, Rules: g.r.Current().Version, Effect: "deny", Reason: "not_allowed", Forwarded: true})
	}
	submit := func(p patch.Patch) string {
		res, err := g.r.Submit(ctx, signed(t, p, "anna", g.anna))
		if err != nil || res.Status != StatusAccepted {
			t.Fatalf("%v %+v", err, res)
		}
		return res.Digest
	}
	decide("getJobs")
	w := submit(widen())
	decide("getJobs")
	submit(patch.Patch{Type: patch.Type, Class: patch.Settings, Issued: at, Modes: []patch.Mode{{Server: "ci", Mode: policy.Enforce}}})
	submit(patch.Patch{Type: patch.Type, Class: patch.Narrow, Issued: at, Expires: t0.Add(time.Hour).Format(time.RFC3339),
		Rules: []policy.Rule{{Agent: "deploy-bot", Server: "ci", Ops: []string{"triggerBuild"}, Effect: policy.Deny}}})
	obs := patch.Patch{Type: patch.Type, Class: patch.ObserveC, Issued: at, Expires: t0.Add(time.Hour).Format(time.RFC3339),
		Rules:    []policy.Rule{{Agent: "deploy-bot", Server: "ci", Ops: []string{"getJobs"}, Effect: policy.Watch}},
		Evidence: []int64{2}, SelfTest: &patch.SelfTest{Allow: []patch.Call{{Agent: "deploy-bot", Server: "ci", Op: "getJobs"}}}}
	if res, err := g.r.Submit(ctx, signed(t, obs, "guardian", g.guard)); err != nil || res.Status != StatusAccepted {
		t.Fatalf("guardian observe patch: %v %+v", err, res)
	}
	submit(patch.Patch{Type: patch.Type, Class: patch.Revoke, Issued: at, Revoke: w})
	decide("triggerBuild")

	golden(t, g, "journal-patches.jsonl")
}

// TestGoldenWithdrawalJournal writes spec/examples/journal-withdrawal.jsonl:
// one stop for each cause and form, for both verifiers to check.
func TestGoldenWithdrawalJournal(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	at := t0.Format(time.RFC3339)
	add := func(r record.Record) {
		if err := g.j.Append(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	allowed := func(attempt string) {
		add(&record.Decision{Attempt: attempt, Server: "ci", Method: "tools/call", Op: "getJobs", Tier: "read", Readable: true,
			Actor: record.Actor{Agent: "deploy-bot", Principal: "anna", Grade: "verified"}, Rules: g.r.Current().Version, Effect: "allow", Reason: "allowed", Forwarded: true})
	}
	submit := func(p patch.Patch) string {
		res, err := g.r.Submit(ctx, signed(t, p, "anna", g.anna))
		if err != nil || res.Status != StatusAccepted {
			t.Fatalf("%v %+v", err, res)
		}
		return res.Digest
	}
	stop := func(attempt string, s record.Stop) {
		s.Attempt, s.Rules, s.Withdrawn = attempt, g.r.Current().Version, record.Time(t0)
		s.At, s.MS = record.Time(t0.Add(8*time.Millisecond)), 8
		add(&s)
	}
	submit(widen())
	allowed("0000000000000001")
	allowed("0000000000000002")
	allowed("0000000000000003")
	allowed("0000000000000004")
	d := submit(patch.Patch{Type: patch.Type, Class: patch.Narrow, Issued: at, Rules: []policy.Rule{{Agent: "deploy-bot", Server: "ci", Ops: []string{"getJobs"}, Effect: policy.Deny}}})
	stop("0000000000000001", record.Stop{Action: record.WouldStop, Cause: record.CausePatch, Source: d, Rule: d[:12] + "/0", Reason: "denied_by_rule",
		Connection: record.ConnLeftOpen, Cancel: record.CancelNotNeeded, Answer: record.AnswerPartial, Messages: 2})
	d = submit(patch.Patch{Type: patch.Type, Class: patch.Settings, Issued: at, Modes: []patch.Mode{{Server: "ci", Mode: policy.Enforce}}})
	rule := g.r.Current().Rules[1].ID
	stop("0000000000000001", record.Stop{Action: record.Stopped, Cause: record.CausePatch, Source: d, Rule: rule, Reason: "denied_by_rule",
		Connection: record.ConnClosed, Cancel: record.CancelSent, Answer: record.AnswerPartial, Messages: 3})
	stop("0000000000000002", record.Stop{Action: record.Stopped, Cause: record.CausePatch, Source: d, Rule: rule, Reason: "denied_by_rule",
		Connection: record.ConnNeverOpened, Cancel: record.CancelNotNeeded, Answer: record.AnswerNone})
	add(&record.Outcome{Attempt: "0000000000000001", Status: "unknown", HTTP: 200, MS: 640})
	add(&record.Signal{JTI: "evt-1", Issuer: "https://idp.example", Event: "session-revoked", Session: "s-1", Subject: "anna", Before: record.Time(t0), SHA256: record.HashOf([]byte("event"))})
	stop("0000000000000003", record.Stop{Action: record.Stopped, Cause: record.CauseEvent, Source: "evt-1", Reason: "token_revoked",
		Connection: record.ConnClosed, Cancel: record.CancelFailed, Answer: record.AnswerNone})
	stop("0000000000000004", record.Stop{Action: record.Stopped, Cause: record.CauseToken, Reason: "token_revoked",
		Connection: record.ConnClosed, Cancel: record.CancelNotNeeded, Answer: record.AnswerComplete, Messages: 1})
	golden(t, g, "journal-withdrawal.jsonl")
}

func golden(t *testing.T, g rig, name string) {
	t.Helper()
	var out bytes.Buffer
	for _, l := range g.store.Lines() {
		out.Write(l)
		out.WriteByte('\n')
	}
	path := "../../../spec/examples/" + name
	if *update {
		if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(want, out.Bytes()) {
		t.Fatalf("golden journal changed; run with -update if intended (%v)", err)
	}
}
