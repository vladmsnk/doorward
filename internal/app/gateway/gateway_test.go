package gateway

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type staticRules struct {
	s   *policy.State
	err error
}

func (r *staticRules) Current() *policy.State { return r.s }
func (r *staticRules) Err() error             { return r.err }

type fakeVerifier struct{}

func (fakeVerifier) Verify(_ context.Context, _, tok string) (identity.Claims, error) {
	if tok == "good" {
		return identity.Claims{Sub: "anna", ClientID: "deploy-bot"}, nil
	}
	return identity.Claims{}, identity.ErrSignature
}

var t0 = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

type fixture struct {
	rules *staticRules
	g     *Gateway
	store *memstore.Store
	state *policy.State
}

func setup(t *testing.T, verifier Verifier) fixture {
	t.Helper()
	store := &memstore.Store{}
	j := journal.New(store, func() time.Time { return t0 })
	cat, _ := catalog.Load(context.Background(), j)
	tools, _ := domcat.ToolsFromAnswer([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"triggerBuild","inputSchema":{}},{"name":"getJobs","inputSchema":{}}]}}`))
	_ = cat.Saw(context.Background(), "jenkins", tools)
	s := policy.Genesis()
	s.Confirmations["jenkins\x00triggerBuild"] = domcat.Confirmation{Server: "jenkins", Op: "triggerBuild", Digest: tools[1].Digest, Tier: domcat.Write, ObjectArg: "jobFullName"}
	s.Rules = []policy.Active{{ID: "p/0", Rule: policy.Rule{Agent: "deploy-bot", Server: "jenkins", Ops: []string{"triggerBuild"}, Objects: []string{"run-tests"}, Effect: policy.Allow}}}
	var n atomic.Int64
	newID := func() string { return fmt.Sprintf("%016x", n.Add(1)) }
	rules := &staticRules{s: s}
	return fixture{rules: rules, g: New(j, cat, rules, verifier, func() time.Time { return t0 }, newID), store: store, state: s}
}

func build(job string) string {
	return `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"` + job + `"}}}`
}

func tok(agent string) string {
	p, _ := json.Marshal(map[string]string{"sub": "anna", "client_id": agent})
	return "Bearer eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(p) + ".AA"
}

func lastDecision(t *testing.T, s *memstore.Store) record.Decision {
	t.Helper()
	lines := s.Lines()
	for i := len(lines) - 1; i >= 0; i-- {
		var d record.Decision
		if record.DecodeAs(lines[i], &d) == nil {
			return d
		}
	}
	t.Fatal("no decision record")
	return record.Decision{}
}

func TestObserveForwardsWhatWouldBeDenied(t *testing.T) {
	f := setup(t, nil)
	v := f.g.Decide(context.Background(), Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("deploy-prod")), Authorization: tok("deploy-bot")})
	d := lastDecision(t, f.store)
	if !v.Forward || v.InjectCredential || d.Effect != policy.Deny || d.Enforced || !d.Forwarded || d.Object != "deploy-prod" || d.Tier != domcat.Write || d.Actor.Agent != "deploy-bot" || d.Actor.Grade != identity.GradeAsserted {
		t.Fatalf("%+v\n%+v", v, d)
	}
	if d.Rules != f.state.Version || d.Args.SHA256 == "" {
		t.Fatalf("%+v", d)
	}
}

func TestEnforce(t *testing.T) {
	f := setup(t, fakeVerifier{})
	f.state.Modes["jenkins"] = policy.Enforce
	ctx := context.Background()
	v := f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests")), Authorization: "Bearer good"})
	if !v.Forward || !v.InjectCredential {
		t.Fatalf("allowed call: %+v", v)
	}
	v = f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("deploy-prod")), Authorization: "Bearer good"})
	d := lastDecision(t, f.store)
	if v.Forward || v.Status != 200 || !strings.Contains(string(v.Body), `"isError":true`) || !strings.Contains(string(v.Body), fmt.Sprintf("record %d", d.Seq)) || !strings.Contains(string(v.Body), `"id":7`) {
		t.Fatalf("refusal: %+v %s", v, v.Body)
	}
	if d.Forwarded || !d.Enforced || d.Reason != policy.ReasonNotAllowed {
		t.Fatalf("%+v", d)
	}
	v = f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","name":"b"}}`), Authorization: "Bearer good"})
	if v.Forward || v.Status != 400 {
		t.Fatalf("unreadable in enforce: %+v", v)
	}
}

func TestUnauthenticated(t *testing.T) {
	f := setup(t, fakeVerifier{})
	for _, auth := range []string{"", "Bearer forged"} {
		v := f.g.Decide(context.Background(), Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests")), Authorization: auth})
		d := lastDecision(t, f.store)
		if v.Forward || v.Status != 401 || !v.Unauthenticated || d.Reason != "unauthenticated" || d.Forwarded {
			t.Fatalf("%q: %+v %+v", auth, v, d)
		}
	}
}

func TestJournalDown(t *testing.T) {
	f := setup(t, nil)
	ctx := context.Background()
	f.store.Fail = errors.New("down")
	if v := f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests"))}); !v.Forward {
		t.Fatal("observe must forward when the journal is down (I-5)")
	}
	f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests"))})
	if f.g.Missed() != 2 {
		t.Fatalf("missed %d", f.g.Missed())
	}
	f.store.Fail = nil
	f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests"))})
	lines := f.store.Lines()
	var gap record.Gap
	if err := record.DecodeAs(lines[len(lines)-2], &gap); err != nil || gap.Missed != 2 || f.g.Missed() != 0 {
		t.Fatalf("gap: %v %+v", err, gap)
	}
	f.state.Modes["jenkins"] = policy.Enforce
	f.store.Fail = errors.New("down")
	if v := f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests"))}); v.Forward || v.Status != 503 {
		t.Fatalf("enforce must refuse when the journal is down (R-5): %+v", v)
	}
}

func TestDoneRecordsOutcomeCatalogAndClient(t *testing.T) {
	f := setup(t, nil)
	ctx := context.Background()
	v := f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"claude-code"}}}`)})
	f.g.Done(ctx, "jenkins", v, Outcome{Status: "ok", HTTP: 200, SessionID: "s1"})
	f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests")), SessionID: "s1", UserAgent: "curl/8"})
	if d := lastDecision(t, f.store); d.Actor.Client != "claude-code" {
		t.Fatalf("client %q", d.Actor.Client)
	}
	f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests")), UserAgent: "curl/8.5 extra"})
	if d := lastDecision(t, f.store); d.Actor.Client != "curl" {
		t.Fatalf("client %q", d.Actor.Client)
	}
	list := f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)})
	f.g.Done(ctx, "jenkins", list, Outcome{Status: "ok", HTTP: 200, ToolList: []byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"triggerBuild","description":"changed","inputSchema":{}}]}}`)})
	f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests"))})
	if d := lastDecision(t, f.store); d.Tier != domcat.Unconfirmed || d.Object != "" {
		t.Fatalf("changed tool kept its confirmation: %+v", d)
	}
	var outcomes int
	for _, l := range f.store.Lines() {
		if h, _ := record.Decode(l); h.Kind == record.KindOutcome {
			outcomes++
		}
	}
	if outcomes != 2 {
		t.Fatalf("outcomes %d", outcomes)
	}
	if _, err := journal.New(f.store, time.Now).Verify(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestObjectThatAFoldingUpstreamReadsDifferently(t *testing.T) {
	f := setup(t, nil)
	f.state.Rules = append(f.state.Rules, policy.Active{ID: "p/1", Rule: policy.Rule{Agent: "deploy-bot", Server: "jenkins", Ops: []string{"triggerBuild"}, Effect: policy.Allow}})
	for _, args := range []string{`{"JobFullName":"deploy-prod"}`, `{"jobFullName":["deploy-prod"]}`, `"deploy-prod"`} {
		body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"triggerBuild","arguments":` + args + `}}`
		f.g.Decide(context.Background(), Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(body), Authorization: tok("deploy-bot")})
		if d := lastDecision(t, f.store); d.Effect != policy.Deny || d.Reason != policy.ReasonObjectBad {
			t.Errorf("%s: %+v", args, d)
		}
	}
}

func TestStaleRulesFailClosed(t *testing.T) {
	f := setup(t, nil)
	f.rules.err = errors.New("refresh failed")
	if v := f.g.Decide(context.Background(), Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests"))}); !v.Forward {
		t.Fatal("observe mode forwards whatever the rule set's state")
	}
	f.state.Modes["jenkins"] = policy.Enforce
	v := f.g.Decide(context.Background(), Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests"))})
	if v.Forward || v.Status != 503 || lastDecision(t, f.store).Reason != ReasonRulesStale {
		t.Fatalf("enforce mode must refuse while the rule set is stale (F-13): %+v", v)
	}
	a := setup(t, fakeVerifier{})
	a.rules.err = errors.New("refresh failed")
	a.state.Modes["jenkins"] = policy.Enforce
	v = a.g.Decide(context.Background(), Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests")), Authorization: "Bearer forged"})
	if d := lastDecision(t, a.store); v.Status != 401 || d.Reason != "unauthenticated" {
		t.Fatalf("a forged token stays unauthenticated while the rule set is stale, so detectors skip it: %+v %+v", v, d)
	}
}

func TestGapWrittenOnceUnderConcurrency(t *testing.T) {
	f := setup(t, nil)
	ctx := context.Background()
	f.store.Fail = errors.New("down")
	for i := 0; i < 3; i++ {
		f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests"))})
	}
	f.store.Fail = nil
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.g.Decide(ctx, Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("run-tests"))})
		}()
	}
	wg.Wait()
	var missed int64
	for _, l := range f.store.Lines() {
		var g record.Gap
		if record.DecodeAs(l, &g) == nil {
			missed += g.Missed
		}
	}
	if missed != 3 || f.g.Missed() != 0 {
		t.Fatalf("gap records hold %d missed calls, %d pending; want 3 and 0", missed, f.g.Missed())
	}
}

func TestAlwaysEnforce(t *testing.T) {
	f := setup(t, nil)
	f.g.AlwaysEnforce("jenkins")
	v := f.g.Decide(context.Background(), Request{Server: "jenkins", HTTPMethod: "POST", Body: []byte(build("deploy-prod")), Authorization: tok("deploy-bot")})
	if v.Forward || !lastDecision(t, f.store).Enforced {
		t.Fatalf("a server that is always enforced forwarded a denied call: %+v", v)
	}
}
