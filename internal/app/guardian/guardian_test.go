package guardian

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/detect"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

var now = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

type fakeTools struct {
	recs     []record.Decision
	pending  []patch.Patch
	proposed []string
	signed   []string
	refuse   []string
}

func (f *fakeTools) Recent(_ context.Context, after int64) ([]record.Decision, int64, bool, error) {
	var out []record.Decision
	for _, d := range f.recs {
		if d.Seq > after {
			out = append(out, d)
		}
		if len(out) == 10 {
			return out, d.Seq, true, nil
		}
	}
	last := after
	if len(out) > 0 {
		last = out[len(out)-1].Seq
	}
	return out, last, false, nil
}

func (f *fakeTools) Active(context.Context) (*policy.State, error)  { return policy.Genesis(), nil }
func (f *fakeTools) Pending(context.Context) ([]patch.Patch, error) { return f.pending, nil }
func (f *fakeTools) Propose(_ context.Context, payload []byte, jws string) (Result, error) {
	if jws != "" {
		f.signed = append(f.signed, jws)
		return Result{Status: "refused", Problems: f.refuse}, nil
	}
	f.proposed = append(f.proposed, string(payload))
	return Result{Status: "pending", Digest: "d"}, nil
}

type explain struct{ err error }

func (e explain) Explain(context.Context, detect.Finding) (string, error) {
	return "Model note: queued 40 builds.", e.err
}

type signer struct{}

func (signer) Sign([]byte) string { return "a.b.c" }

func burst() *fakeTools {
	f := &fakeTools{}
	for i := 1; i <= 40; i++ {
		f.recs = append(f.recs, record.Decision{Head: record.Head{Seq: int64(i), TS: record.Time(now.Add(-time.Minute))}, Server: "jenkins",
			Op: "triggerBuild", Tier: catalog.Write, Readable: true, Actor: record.Actor{Agent: "deploy-bot"}, Effect: policy.Allow})
	}
	return f
}

func TestOnceProposesEachFindingOnce(t *testing.T) {
	f := burst()
	g := New(f, explain{}, nil, detect.Defaults(), func() time.Time { return now })
	out, err := g.Once(context.Background())
	if err != nil || len(out) != 1 || len(f.proposed) != 1 || !strings.Contains(f.proposed[0], "Model note: queued 40 builds.") {
		t.Fatalf("%v %+v %v", err, out, f.proposed)
	}
	if out, _ := g.Once(context.Background()); len(out) != 0 {
		t.Fatal("proposed twice")
	}
}

func TestPendingProposalCoversAFinding(t *testing.T) {
	f := burst()
	f.pending = []patch.Patch{{Rules: []policy.Rule{{Agent: "deploy-bot", Server: "jenkins", Ops: []string{"triggerBuild"}, Effect: policy.Deny}}}}
	g := New(f, nil, nil, detect.Defaults(), func() time.Time { return now })
	if out, _ := g.Once(context.Background()); len(out) != 0 {
		t.Fatal("a pending proposal must cover the finding")
	}
}

func TestSignedFirstThenProposal(t *testing.T) {
	f := burst()
	f.refuse = []string{patch.CodeClassNotAllowed}
	g := New(f, explain{err: errors.New("down")}, signer{}, detect.Defaults(), func() time.Time { return now })
	if _, err := g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.signed) != 1 || len(f.proposed) != 1 || strings.Contains(f.proposed[0], "Model note") {
		t.Fatalf("a key not allowed to sign narrow falls back to a proposal, and a failed model adds nothing (F-12): %v %v", f.signed, f.proposed)
	}
}
