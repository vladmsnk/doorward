package rules

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type memProps struct {
	mu sync.Mutex
	m  map[string]Proposal
}

func (p *memProps) Save(_ context.Context, x Proposal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m[x.Digest] = x
	return nil
}

func (p *memProps) Get(_ context.Context, d string) (Proposal, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	x, ok := p.m[d]
	if !ok {
		return x, errors.New("not found")
	}
	return x, nil
}

func (p *memProps) List(context.Context) ([]Proposal, error) { return nil, nil }

func (p *memProps) SetStatus(_ context.Context, d, s string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	x := p.m[d]
	x.Status = s
	p.m[d] = x
	return nil
}

var t0 = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

func key(seed byte) (ed25519.PrivateKey, string) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
	return priv, base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
}

type rig struct {
	r      *Rules
	j      *journal.Journal
	store  *memstore.Store
	anna   ed25519.PrivateKey
	guard  ed25519.PrivateKey
	props  *memProps
	config Config
}

func setup(t *testing.T) rig {
	t.Helper()
	anna, annaPub := key(1)
	guard, guardPub := key(2)
	store := &memstore.Store{}
	j := journal.New(store, func() time.Time { return t0 })
	cat, _ := catalog.Load(context.Background(), j)
	cfg := Config{
		Trust: []record.TrustKey{
			{KID: "anna", Role: patch.RoleHuman, Classes: []string{patch.Widen, patch.Narrow, patch.Revoke, patch.Settings}, PublicKey: annaPub},
			{KID: "guardian", Role: patch.RoleGuardian, Classes: []string{patch.ObserveC}, PublicKey: guardPub, MaxTTLS: 3600},
		},
		Servers: []string{"jenkins"}, ProposalTTL: time.Hour,
	}
	props := &memProps{m: map[string]Proposal{}}
	r, err := Load(context.Background(), j, cat, props, cfg, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	return rig{r: r, j: j, store: store, anna: anna, guard: guard, props: props, config: cfg}
}

func signed(t *testing.T, p patch.Patch, kid string, k ed25519.PrivateKey) string {
	t.Helper()
	b, err := patch.Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	return patch.Sign(b, kid, k)
}

func widen() patch.Patch {
	return patch.Patch{Type: patch.Type, Class: patch.Widen, Issued: t0.Format(time.RFC3339),
		Rules: []policy.Rule{{Agent: "deploy-bot", Server: "jenkins", Ops: []string{"getJobs"}, Effect: policy.Allow}}}
}

func TestSubmitRecordsBeforeApplying(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	v0 := g.r.Current().Version
	res, err := g.r.Submit(ctx, signed(t, widen(), "anna", g.anna))
	if err != nil || res.Status != StatusAccepted {
		t.Fatalf("%v %+v", err, res)
	}
	line, _ := g.j.Get(ctx, res.Seq)
	var pr record.Patch
	if err := record.DecodeAs(line, &pr); err != nil || pr.RulesBefore != v0 || pr.RulesAfter != g.r.Current().Version || pr.KID != "anna" {
		t.Fatalf("%v %+v", err, pr)
	}
	if len(g.r.Active()) != 1 {
		t.Fatal("rule not active")
	}
	again, _ := g.r.Submit(ctx, signed(t, widen(), "anna", g.anna))
	if again.Status != StatusRefused || !slices.Contains(again.Problems, CodeAlreadyAccepted) {
		t.Fatalf("%+v", again)
	}
}

func TestRestartRebuildsTheSameRuleSet(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	_, _ = g.r.Submit(ctx, signed(t, widen(), "anna", g.anna))
	cat, _ := catalog.Load(ctx, g.j)
	again, err := Load(ctx, g.j, cat, g.props, g.config, func() time.Time { return t0 })
	if err != nil || again.Current().Version != g.r.Current().Version {
		t.Fatalf("%v", err)
	}
	trusts := 0
	for _, l := range g.store.Lines() {
		if h, _ := record.Decode(l); h.Kind == record.KindTrust {
			trusts++
		}
	}
	if trusts != 1 {
		t.Fatalf("trust records: %d", trusts)
	}
}

func TestRefusals(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	mallory, _ := key(9)
	cases := map[string]struct {
		jws  string
		want string
	}{
		"unknown key":           {signed(t, widen(), "mallory", mallory), patch.CodeUnknownKey},
		"forged":                {signed(t, widen(), "anna", mallory), patch.CodeBadSignature},
		"guardian widens (R-7)": {signed(t, widen(), "guardian", g.guard), patch.CodeGuardianWidens},
		"garbage":               {"x.y", patch.CodeBadSignature},
	}
	for name, c := range cases {
		res, err := g.r.Submit(ctx, c.jws)
		if err != nil || res.Status != StatusRefused || !slices.Contains(res.Problems, c.want) {
			t.Errorf("%s: %v %+v", name, err, res)
		}
	}
	if len(g.r.Active()) != 0 {
		t.Fatal("a refused patch applied")
	}
}

func TestTamperedJournalStopsLoading(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	_, _ = g.r.Submit(ctx, signed(t, widen(), "anna", g.anna))
	evil := &memstore.Store{}
	ej := journal.New(evil, func() time.Time { return t0 })
	for _, l := range g.store.Lines() {
		h, _ := record.Decode(l)
		if h.Kind == record.KindPatch {
			var pr record.Patch
			_ = record.DecodeAs(l, &pr)
			pr.RulesAfter = pr.RulesBefore
			_ = ej.Append(ctx, &record.Patch{Digest: pr.Digest, JWS: pr.JWS, KID: pr.KID, Class: pr.Class, RulesBefore: pr.RulesBefore, RulesAfter: pr.RulesAfter})
			continue
		}
		var tr record.Trust
		if record.DecodeAs(l, &tr) == nil {
			_ = ej.Append(ctx, &record.Trust{Keys: tr.Keys})
		}
	}
	cat, _ := catalog.Load(ctx, ej)
	if _, err := Load(ctx, ej, cat, g.props, g.config, func() time.Time { return t0 }); !errors.Is(err, ErrJournal) {
		t.Fatalf("loaded a journal whose patch record lies: %v", err)
	}
}

func TestProposeAndReplay(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	_, _ = g.r.Submit(ctx, signed(t, widen(), "anna", g.anna))
	d := &record.Decision{Attempt: "a", Server: "jenkins", Method: "tools/call", Op: "getJobs", Tier: "write", Readable: true,
		Actor: record.Actor{Agent: "deploy-bot", Grade: "asserted"}, Rules: g.r.Current().Version, Effect: "allow", Reason: "allowed", Forwarded: true}
	if err := g.j.Append(ctx, d); err != nil {
		t.Fatal(err)
	}
	p := patch.Patch{Type: patch.Type, Class: patch.Narrow, Issued: t0.Format(time.RFC3339), Expires: t0.Add(time.Hour).Format(time.RFC3339),
		Rules:    []policy.Rule{{Agent: "deploy-bot", Server: "jenkins", Ops: []string{"getJobs"}, Effect: policy.Deny}},
		Evidence: []int64{d.Seq},
		SelfTest: &patch.SelfTest{Deny: []patch.Call{{Agent: "deploy-bot", Server: "jenkins", Op: "getJobs"}}}}
	payload, _ := patch.Encode(p)
	res, err := g.r.Propose(ctx, payload, "guardian")
	if err != nil || res.Status != StatusPending {
		t.Fatalf("%v %+v", err, res)
	}
	changes, err := g.r.Replay(ctx, payload, t0.Add(-time.Hour))
	if err != nil || len(changes) != 1 || changes[0].After != policy.Deny {
		t.Fatalf("%v %+v", err, changes)
	}
	acc, _ := g.r.Submit(ctx, patch.Sign(payload, "anna", g.anna))
	if acc.Status != StatusAccepted {
		t.Fatalf("%+v", acc)
	}
	if got, _ := g.props.Get(ctx, res.Digest); got.Status != StatusAccepted {
		t.Fatalf("proposal status %q", got.Status)
	}
	bad := p
	bad.Rules = []policy.Rule{{Agent: "report-bot", Server: "jenkins", Ops: []string{"getJobs"}, Effect: policy.Deny}}
	bp, _ := patch.Encode(bad)
	if res, _ := g.r.Propose(ctx, bp, "guardian"); res.Status != StatusRefused || !slices.Contains(res.Problems, patch.CodeAgentNotEvidenced) {
		t.Fatalf("%+v", res)
	}
}

func TestTrustComesFromConfigurationOnly(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	mallory, malloryPub := key(9)
	evil := g.config
	evil.Trust = append([]record.TrustKey{{KID: "mallory", Role: patch.RoleHuman, Classes: []string{patch.Widen}, PublicKey: malloryPub}}, g.config.Trust...)
	cat, _ := catalog.Load(ctx, g.j)
	other, err := Load(ctx, g.j, cat, g.props, evil, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	everything := patch.Patch{Type: patch.Type, Class: patch.Widen, Issued: t0.Format(time.RFC3339),
		Rules: []policy.Rule{{Agent: policy.Any, Server: "jenkins", Ops: []string{policy.Any}, Effect: policy.Allow}}}
	if res, _ := other.Submit(ctx, signed(t, everything, "mallory", mallory)); res.Status != StatusAccepted {
		t.Fatalf("setup: %+v", res)
	}
	if err := g.r.Refresh(ctx); !errors.Is(err, ErrJournal) || g.r.Err() == nil {
		t.Fatalf("a patch signed by a key this instance does not trust must not apply: %v", err)
	}
	if len(g.r.Active()) != 0 {
		t.Fatal("the foreign patch applied")
	}
	if _, err := Load(ctx, g.j, cat, g.props, g.config, func() time.Time { return t0 }); !errors.Is(err, ErrJournal) {
		t.Fatalf("restart with the real configuration must refuse the journal: %v", err)
	}
}

func TestGuardianWidenInTheJournalIsRefused(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	payload, _ := patch.Encode(widen())
	jws := patch.Sign(payload, "guardian", g.guard)
	before := g.r.Current()
	after := patch.Apply(before, widen(), patch.Digest(payload))
	_ = g.j.Append(ctx, &record.Patch{Digest: patch.Digest(payload), JWS: jws, KID: "guardian", Class: patch.Widen, RulesBefore: before.Version, RulesAfter: after.Version})
	cat, _ := catalog.Load(ctx, g.j)
	if _, err := Load(ctx, g.j, cat, g.props, g.config, func() time.Time { return t0 }); !errors.Is(err, ErrJournal) {
		t.Fatalf("R-7 must hold for patches read from the journal: %v", err)
	}
}

func TestConcurrentSubmitsKeepOneVersionChain(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	cat, _ := catalog.Load(ctx, g.j)
	b, err := Load(ctx, g.j, cat, g.props, g.config, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Refresh(ctx)
	if res, _ := g.r.Submit(ctx, signed(t, widen(), "anna", g.anna)); res.Status != StatusAccepted {
		t.Fatal(res)
	}
	second := widen()
	second.Rules[0].Ops = []string{"getBuild"}
	b.mu.Lock()
	_, err = b.submit(ctx, signed(t, second, "anna", g.anna))
	b.mu.Unlock()
	if !errors.Is(err, journal.ErrConflict) {
		t.Fatalf("a submit behind another instance's patch must not append: %v", err)
	}
	if res, err := b.Submit(ctx, signed(t, second, "anna", g.anna)); err != nil || res.Status != StatusAccepted {
		t.Fatalf("%v %+v", err, res)
	}
	if again, err := Load(ctx, g.j, cat, g.props, g.config, func() time.Time { return t0 }); err != nil || len(again.Active()) != 2 {
		t.Fatalf("restart after concurrent submits: %v", err)
	}
}
