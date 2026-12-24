package rules

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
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
		Servers: []string{"ci"}, ProposalTTL: time.Hour,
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
		Rules: []policy.Rule{{Agent: "deploy-bot", Server: "ci", Ops: []string{"getJobs"}, Effect: policy.Allow}}}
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
	d := &record.Decision{Attempt: "a", Server: "ci", Method: "tools/call", Op: "getJobs", Tier: "write", Readable: true,
		Actor: record.Actor{Agent: "deploy-bot", Grade: "asserted"}, Rules: g.r.Current().Version, Effect: "allow", Reason: "allowed", Forwarded: true}
	if err := g.j.Append(ctx, d); err != nil {
		t.Fatal(err)
	}
	p := patch.Patch{Type: patch.Type, Class: patch.Narrow, Issued: t0.Format(time.RFC3339), Expires: t0.Add(time.Hour).Format(time.RFC3339),
		Rules:    []policy.Rule{{Agent: "deploy-bot", Server: "ci", Ops: []string{"getJobs"}, Effect: policy.Deny}},
		Evidence: []int64{d.Seq},
		SelfTest: &patch.SelfTest{Deny: []patch.Call{{Agent: "deploy-bot", Server: "ci", Op: "getJobs"}}}}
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
	bad.Rules = []policy.Rule{{Agent: "report-bot", Server: "ci", Ops: []string{"getJobs"}, Effect: policy.Deny}}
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
		Rules: []policy.Rule{{Agent: policy.Any, Server: "ci", Ops: []string{policy.Any}, Effect: policy.Allow}}}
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

// inject appends a patch record as a database writer could, with
// versions that chain, bypassing Submit.
func inject(t *testing.T, g rig, p patch.Patch, kid string, k ed25519.PrivateKey) {
	t.Helper()
	ctx := context.Background()
	if err := g.r.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	payload, err := patch.Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	before := g.r.Current()
	after := patch.Apply(before, p, patch.Digest(payload))
	rec := &record.Patch{Digest: patch.Digest(payload), JWS: patch.Sign(payload, kid, k), KID: kid, Class: p.Class,
		RulesBefore: before.Version, RulesAfter: after.Version}
	if err := g.j.Append(ctx, rec); err != nil {
		t.Fatal(err)
	}
}

func evidenceOf(t *testing.T, g rig, agent string) int64 {
	t.Helper()
	d := &record.Decision{Attempt: "a1", Server: "ci", Method: "tools/call", Op: "getJobs", Tier: "read", Readable: true,
		Actor: record.Actor{Agent: agent, Grade: "asserted"}, Rules: g.r.Current().Version, Effect: policy.Deny, Reason: "no_rule"}
	if err := g.j.Append(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	return d.Seq
}

func watch(agent string, evidence ...int64) patch.Patch {
	return patch.Patch{Type: patch.Type, Class: patch.ObserveC, Issued: t0.Format(time.RFC3339),
		Expires:  t0.Add(time.Hour).Format(time.RFC3339),
		Rules:    []policy.Rule{{Agent: agent, Server: "ci", Ops: []string{"getJobs"}, Effect: policy.Watch}},
		Evidence: evidence}
}

func reload(g rig, cfg Config) error {
	ctx := context.Background()
	cat, _ := catalog.Load(ctx, g.j)
	_, err := Load(ctx, g.j, cat, g.props, cfg, func() time.Time { return t0 })
	return err
}

func TestJournalPatchesAreRecheckedAgainstTheirKey(t *testing.T) {
	cases := map[string]func(g rig) (patch.Patch, string, ed25519.PrivateKey){
		"guardian widens (R-7)": func(g rig) (patch.Patch, string, ed25519.PrivateKey) {
			return widen(), "guardian", g.guard
		},
		"class the key may not sign": func(g rig) (patch.Patch, string, ed25519.PrivateKey) {
			p := watch("deploy-bot", evidenceOf(t, g, "deploy-bot"))
			p.Class, p.Rules[0].Effect = patch.Narrow, policy.Deny
			return p, "guardian", g.guard
		},
		"guardian without expiry (R-8)": func(g rig) (patch.Patch, string, ed25519.PrivateKey) {
			p := watch("deploy-bot", evidenceOf(t, g, "deploy-bot"))
			p.Expires = ""
			return p, "guardian", g.guard
		},
		"guardian beyond its max_ttl (R-8)": func(g rig) (patch.Patch, string, ed25519.PrivateKey) {
			p := watch("deploy-bot", evidenceOf(t, g, "deploy-bot"))
			p.Expires = t0.Add(30 * 24 * time.Hour).Format(time.RFC3339)
			return p, "guardian", g.guard
		},
		"guardian without evidence (R-9)": func(g rig) (patch.Patch, string, ed25519.PrivateKey) {
			return watch("deploy-bot"), "guardian", g.guard
		},
		"guardian naming an agent outside its evidence (R-9)": func(g rig) (patch.Patch, string, ed25519.PrivateKey) {
			return watch("deploy-bot", evidenceOf(t, g, "other-bot")), "guardian", g.guard
		},
		"guardian with a wildcard agent": func(g rig) (patch.Patch, string, ed25519.PrivateKey) {
			return watch(policy.Any, evidenceOf(t, g, "deploy-bot")), "guardian", g.guard
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			g := setup(t)
			p, kid, k := mk(g)
			inject(t, g, p, kid, k)
			if err := reload(g, g.config); !errors.Is(err, ErrJournal) {
				t.Fatalf("loaded: %v", err)
			}
		})
	}
	t.Run("guardian citing a record after the patch", func(t *testing.T) {
		g := setup(t)
		_ = g.r.Refresh(context.Background())
		inject(t, g, watch("deploy-bot", int64(len(g.store.Lines()))+2), "guardian", g.guard)
		evidenceOf(t, g, "deploy-bot")
		if err := reload(g, g.config); !errors.Is(err, ErrJournal) {
			t.Fatalf("loaded: %v", err)
		}
	})
	t.Run("a guardian patch within its bounds loads", func(t *testing.T) {
		g := setup(t)
		inject(t, g, watch("deploy-bot", evidenceOf(t, g, "deploy-bot")), "guardian", g.guard)
		if err := reload(g, g.config); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRetiredKey(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	res, err := g.r.Submit(ctx, signed(t, widen(), "anna", g.anna))
	if err != nil || res.Status != StatusAccepted {
		t.Fatal(err, res)
	}
	retired := g.config
	retired.Trust = slices.Clone(g.config.Trust)
	retired.Trust[0].RetiredAfter = res.Seq
	if err := reload(g, retired); err != nil {
		t.Fatalf("patches signed before retirement must still load: %v", err)
	}
	cat, _ := catalog.Load(ctx, g.j)
	r, err := Load(ctx, g.j, cat, g.props, retired, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	second := widen()
	second.Rules[0].Ops = []string{"getBuild"}
	if res, err := r.Submit(ctx, signed(t, second, "anna", g.anna)); err != nil || !slices.Contains(res.Problems, patch.CodeKeyRetired) {
		t.Fatalf("a retired key signed a new patch: %v %+v", err, res)
	}
	inject(t, g, second, "anna", g.anna)
	if err := reload(g, retired); !errors.Is(err, ErrJournal) {
		t.Fatalf("a retired key's patch written to the journal loaded: %v", err)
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
	_, err = b.submit(ctx, signed(t, second, "anna", g.anna), nil)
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

func TestManyInstancesSubmittingAtOnceAllSucceed(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	cat, _ := catalog.Load(ctx, g.j)
	const n = 8
	errs := make(chan error, n)
	for i := range n {
		r, err := Load(ctx, g.j, cat, g.props, g.config, func() time.Time { return t0 })
		if err != nil {
			t.Fatal(err)
		}
		p := widen()
		p.Rules[0].Agent = fmt.Sprintf("bot-%d", i)
		jws := signed(t, p, "anna", g.anna)
		go func() {
			res, err := r.Submit(ctx, jws)
			if err == nil && res.Status != StatusAccepted {
				err = fmt.Errorf("%+v", res)
			}
			errs <- err
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Errorf("a submit lost the race for good: %v", err)
		}
	}
	if again, err := Load(ctx, g.j, cat, g.props, g.config, func() time.Time { return t0 }); err != nil || len(again.Active()) != n {
		t.Fatalf("restart: %v", err)
	}
}

// slowReads is a store whose single records are read when told, or not at
// all.
type slowReads struct {
	*memstore.Store
	gets  atomic.Int64
	fail  error
	began chan struct{}
	goOn  chan struct{}
}

func (s *slowReads) Get(ctx context.Context, seq int64) ([]byte, error) {
	s.gets.Add(1)
	if s.began != nil {
		s.began <- struct{}{}
		<-s.goOn
	}
	if s.fail != nil {
		return nil, s.fail
	}
	return s.Store.Get(ctx, seq)
}

func (g rig) over(t *testing.T, s *slowReads) *Rules {
	t.Helper()
	s.Store = g.store
	j := journal.New(s, func() time.Time { return t0 })
	cat, _ := catalog.Load(context.Background(), j)
	r, err := Load(context.Background(), j, cat, g.props, g.config, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestEvidenceHoldsUpNoWithdrawal (W-3): it is as long as its author likes.
func TestEvidenceHoldsUpNoWithdrawal(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	p := watch("deploy-bot", slices.Repeat([]int64{evidenceOf(t, g, "deploy-bot")}, patch.MaxEvidence)...)
	payload, _ := patch.Encode(p)
	for name, begin := range map[string]func(*Rules) (Result, error){
		"signed":   func(r *Rules) (Result, error) { return r.Submit(ctx, signed(t, p, "guardian", g.guard)) },
		"proposed": func(r *Rules) (Result, error) { return r.Propose(ctx, payload, "guardian") },
	} {
		t.Run(name, func(t *testing.T) {
			s := &slowReads{}
			r := g.over(t, s)
			s.began, s.goOn = make(chan struct{}, 1), make(chan struct{})
			done := make(chan Result, 1)
			go func() {
				res, err := begin(r)
				if err != nil {
					t.Error(err)
				}
				done <- res
			}()
			<-s.began
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				deny := widen()
				deny.Class, deny.Note, deny.Rules = patch.Narrow, name, slices.Clone(deny.Rules)
				deny.Rules[0].Effect = policy.Deny
				if res, err := r.Submit(ctx, signed(t, deny, "anna", g.anna)); err != nil || res.Status != StatusAccepted {
					t.Errorf("%v %+v", err, res)
				}
			}()
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Error("a withdrawal waits for the evidence of another patch")
			}
			close(s.goOn)
			if res := <-done; slices.Contains(res.Problems, patch.CodeEvidenceUnknown) {
				t.Errorf("%+v", res)
			}
			if n := s.gets.Load(); n != 1 {
				t.Errorf("one record was read %d times", n)
			}
		})
	}
}

// TestUnreadEvidenceIsNoVerdict on the patch: neither a new one is
// refused for it nor the journal.
func TestUnreadEvidenceIsNoVerdict(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	p := watch("deploy-bot", evidenceOf(t, g, "deploy-bot"))
	p.SelfTest = &patch.SelfTest{Deny: []patch.Call{{Agent: "deploy-bot", Server: "ci", Op: "getJobs"}}}
	payload, _ := patch.Encode(p)
	s := &slowReads{}
	r := g.over(t, s)
	down := errors.New("no database")
	s.fail = down
	if res, err := r.Submit(ctx, signed(t, p, "guardian", g.guard)); !errors.Is(err, down) {
		t.Fatalf("%v %+v", err, res)
	}
	if res, err := r.Propose(ctx, payload, "guardian"); !errors.Is(err, down) || len(g.props.m) != 0 {
		t.Fatalf("%v %+v", err, res)
	}
	if res, err := g.r.Submit(ctx, signed(t, p, "guardian", g.guard)); err != nil || res.Status != StatusAccepted {
		t.Fatalf("%v %+v", err, res)
	}
	if err := r.Refresh(ctx); !errors.Is(err, down) || errors.Is(err, ErrJournal) {
		t.Fatalf("another instance: %v", err)
	}
	s.fail = nil
	if err := r.Refresh(ctx); err != nil || r.Current().Version != g.r.Current().Version {
		t.Fatalf("once it can be read: %v", err)
	}
}

// stuck is a proposal table that does not answer.
type stuck struct{ *memProps }

func (stuck) Get(ctx context.Context, _ string) (Proposal, error) {
	<-ctx.Done()
	return Proposal{}, ctx.Err()
}

// TestTheProposalDelaysNoStop (W-3): requests run on until the accepted
// patch is told.
func TestTheProposalDelaysNoStop(t *testing.T) {
	g := setup(t)
	g.r.props = stuck{g.props}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	told := false
	g.r.OnChange(func([]policy.Change) {
		told = ctx.Err() == nil
		cancel()
	})
	res, err := g.r.Submit(ctx, signed(t, deny("deploy-bot"), "anna", g.anna))
	if err != nil || res.Status != StatusAccepted || !told {
		t.Fatalf("%+v %v, told in time: %v", res, err, told)
	}
}
