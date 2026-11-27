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
		_ = g.j.Append(ctx, &record.Decision{Attempt: "0000000000000001", Server: "jenkins", Method: "tools/call", Op: op, Tier: "unconfirmed", Readable: true,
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
	submit(patch.Patch{Type: patch.Type, Class: patch.Settings, Issued: at, Modes: []patch.Mode{{Server: "jenkins", Mode: policy.Enforce}}})
	submit(patch.Patch{Type: patch.Type, Class: patch.Narrow, Issued: at, Expires: t0.Add(time.Hour).Format(time.RFC3339),
		Rules: []policy.Rule{{Agent: "deploy-bot", Server: "jenkins", Ops: []string{"triggerBuild"}, Effect: policy.Deny}}})
	obs := patch.Patch{Type: patch.Type, Class: patch.ObserveC, Issued: at, Expires: t0.Add(time.Hour).Format(time.RFC3339),
		Rules:    []policy.Rule{{Agent: "deploy-bot", Server: "jenkins", Ops: []string{"getJobs"}, Effect: policy.Watch}},
		Evidence: []int64{2}, SelfTest: &patch.SelfTest{Allow: []patch.Call{{Agent: "deploy-bot", Server: "jenkins", Op: "getJobs"}}}}
	if res, err := g.r.Submit(ctx, signed(t, obs, "guardian", g.guard)); err != nil || res.Status != StatusAccepted {
		t.Fatalf("guardian observe patch: %v %+v", err, res)
	}
	submit(patch.Patch{Type: patch.Type, Class: patch.Revoke, Issued: at, Revoke: w})
	decide("triggerBuild")

	var out bytes.Buffer
	for _, l := range g.store.Lines() {
		out.Write(l)
		out.WriteByte('\n')
	}
	path := "../../../spec/examples/journal-patches.jsonl"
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
