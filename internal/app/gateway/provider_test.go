package gateway

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/detect"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// lifeVerifier accepts "good…" tokens, valid for life.
type lifeVerifier struct{ life time.Duration }

func (v lifeVerifier) Verify(_ context.Context, _, tok string) (identity.Claims, error) {
	if !strings.HasPrefix(tok, "good") {
		return identity.Claims{}, identity.ErrSignature
	}
	exp := float64(t0.Add(v.life).Unix())
	return identity.Claims{Sub: "anna", ClientID: "deploy-bot", Exp: &exp}, nil
}

type fakeProvider struct {
	mu      sync.Mutex
	says    map[string]error
	asked   []string
	covered *Withdrawn
}

func (p *fakeProvider) Standing(_ context.Context, tok string, _ identity.Claims) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, tok)
	return p.says[tok]
}

func (p *fakeProvider) Covered(c identity.Claims) (Withdrawn, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.covered == nil || c.Sub != "anna" {
		return Withdrawn{}, false
	}
	return *p.covered, true
}

func (p *fakeProvider) say(tok string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.says[tok] = err
}

func providerSetup(t *testing.T, mode string, life time.Duration) (*liveFixture, *fakeProvider) {
	t.Helper()
	f := liveSetup(t, mode)
	f.g.verifier = lifeVerifier{life}
	p := &fakeProvider{says: map[string]error{}}
	f.g.WithProvider(p)
	return f, p
}

func (f *liveFixture) call(tok string) Verdict {
	return f.g.Decide(context.Background(), Request{Server: "ci", HTTPMethod: "POST", Body: []byte(build("run-tests")), Authorization: "Bearer " + tok})
}

func TestNewCallsAndTheProvider(t *testing.T) {
	gone := Withdrawn{At: t0}
	cases := []struct {
		name, mode, token string
		life              time.Duration
		says              error
		status            int
		reason, grade     string
	}{
		{"stands", policy.Enforce, "good", time.Hour, nil, 0, policy.ReasonAllowed, "verified"},
		{"withdrawn", policy.Enforce, "good", time.Hour, gone, 401, record.ReasonTokenRevoked, "asserted"},
		{"withdrawn, observe mode", policy.Observe, "good", time.Hour, gone, 401, record.ReasonTokenRevoked, "asserted"},
		{"withdrawn by an event at its last second", policy.Enforce, "good", time.Second, Withdrawn{Event: "e", At: t0}, 401, record.ReasonTokenRevoked, "asserted"},
		{"not active because it expired", policy.Enforce, "good", time.Second, gone, 401, record.ReasonUnauthenticated, "asserted"},
		{"no answer", policy.Enforce, "good", time.Hour, ErrProviderUnreachable, 503, record.ReasonUnreachable, "verified"},
		{"no answer, observe mode", policy.Observe, "good", time.Hour, ErrProviderUnreachable, 0, policy.ReasonAllowed, "verified"},
		{"a provider cannot vouch for a forged token (W-6)", policy.Enforce, "forged", time.Hour, nil, 401, record.ReasonUnauthenticated, "asserted"},
	}
	for _, x := range cases {
		f, p := providerSetup(t, x.mode, x.life)
		p.say(x.token, x.says)
		v := f.call(x.token)
		d := lastDecision(t, f.store)
		if v.Status != x.status || v.Forward != (x.status == 0) || v.Unauthenticated != (x.status == 401) || d.Reason != x.reason || d.Actor.Grade != x.grade || d.Forwarded != v.Forward {
			t.Errorf("%s: %+v\n%+v", x.name, v, d)
		}
		if x.token == "forged" && len(p.asked) != 0 {
			t.Errorf("%s: the provider was asked about a token that does not verify", x.name)
		}
		if x.status == 401 && detect.Attributable(d) {
			t.Errorf("%s: evidence against the agent it names (T-19)", x.name)
		}
	}
}

func TestWithdrawnTokenStopsItsRequests(t *testing.T) {
	cases := []struct {
		name, mode string
		life       time.Duration
		says       error
		action     string
		cause      string
	}{
		{"withdrawn", policy.Enforce, time.Hour, Withdrawn{At: t0.Add(-7 * time.Millisecond)}, record.Stopped, record.CauseToken},
		{"by an event", policy.Enforce, time.Hour, Withdrawn{Event: "evt", At: t0.Add(-7 * time.Millisecond)}, record.Stopped, record.CauseEvent},
		{"observe mode", policy.Observe, time.Hour, Withdrawn{At: t0.Add(-7 * time.Millisecond)}, record.WouldStop, record.CauseToken},
		{"still stands", policy.Enforce, time.Hour, nil, "", ""},
		{"no answer: running requests go on", policy.Enforce, time.Hour, ErrProviderUnreachable, "", ""},
		{"not active, but about to expire (A5)", policy.Enforce, 4 * time.Second, Withdrawn{At: t0}, "", ""},
	}
	for _, x := range cases {
		t.Run(x.name, func(t *testing.T) {
			f, p := providerSetup(t, x.mode, x.life)
			var mine []*fakeConn
			for range 3 {
				c := newConn()
				f.g.Track(f.call("good-1"), c)
				mine = append(mine, c)
			}
			other := newConn()
			f.g.Track(f.call("good-2"), other)
			p.asked = nil
			p.say("good-1", x.says)
			err := f.g.CheckTokens(context.Background())
			if (err != nil) != (x.says == ErrProviderUnreachable) { //nolint:errorlint // the test's own value
				t.Errorf("error %v", err)
			}
			if len(p.asked) > 2 {
				t.Errorf("asked %v: once per token is enough", p.asked)
			}
			want := 0
			if x.action != "" {
				want = 3
			}
			waitFor(t, func() bool { return len(f.stops(t)) == want })
			for i, c := range mine {
				if closed := c.closes() == 1; closed != (x.action == record.Stopped) {
					t.Errorf("request %d: closed %d times", i, c.closes())
				}
				if x.action == record.Stopped {
					if s := c.wait(t); s.Why != WhyRevoked || s.Seq == 0 {
						t.Errorf("told %+v", s)
					}
				}
			}
			for _, s := range f.stops(t) {
				source := ""
				if x.cause == record.CauseEvent {
					source = "evt"
				}
				if s.Action != x.action || s.Cause != x.cause || s.Source != source || s.Reason != record.ReasonTokenRevoked || s.Rule != "" || s.MS != 7 || s.Rules != f.state.Version {
					t.Errorf("%+v", s)
				}
			}
			if other.closes() != 0 {
				t.Error("a request with another token was stopped (W-2)")
			}
		})
	}
}

// TestAThousandTokensAreCheckedInTime: each has its own token and the
// provider takes 50 ms to answer.
func TestAThousandTokensAreCheckedInTime(t *testing.T) {
	f, p := providerSetup(t, policy.Enforce, time.Hour)
	for i := range 1000 {
		tok := fmt.Sprintf("good-%d", i)
		f.g.Track(f.call(tok), newConn())
	}
	f.g.WithProvider(slowProvider{p, 50 * time.Millisecond})
	start := time.Now()
	if err := f.g.CheckTokens(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("1,000 tokens took %v", d)
	} else {
		t.Logf("1,000 tokens in %v", d)
	}
}

// TestTooManyTokensForTheProvider: the operator hears that the limit is
// not kept.
func TestTooManyTokensForTheProvider(t *testing.T) {
	f, p := providerSetup(t, policy.Enforce, time.Hour)
	for i := range maxAsking + 1 {
		f.g.Track(f.call(fmt.Sprintf("good-%d", i)), newConn())
	}
	f.g.WithProvider(slowProvider{p, roundLimit/2 + 50*time.Millisecond})
	if err := f.g.CheckTokens(context.Background()); !errors.Is(err, ErrChecksTakeLong) {
		t.Fatal(err)
	}
}

// TestTokensAreAskedAboutInTurns (W-3): an agent or a person with many
// tokens delays only their own.
func TestTokensAreAskedAboutInTurns(t *testing.T) {
	g := New(nil, nil, nil, nil, time.Now, nil)
	tokens := map[string][]*tracked{}
	hold := func(agent, person string, names ...string) {
		for _, n := range names {
			tokens[n] = []*tracked{{actor: record.Actor{Agent: agent, Principal: person}}}
		}
	}
	hold("a", "anna", "a1", "a2", "a3", "a4")
	hold("a", "boris", "b1")
	hold("c", "carl", "c1", "c2")
	g.asked = map[string]time.Time{"a1": t0, "c1": t0.Add(-1), "gone": t0}
	if got := fmt.Sprint(g.inTurns(tokens)); got != "[a2 c2 b1 c1 a3 a4 a1]" {
		t.Error(got)
	}
	if len(g.asked) != 2 {
		t.Errorf("%v", g.asked)
	}
}

// TestARoundEndsInTime: what is left out comes first in the next one.
func TestARoundEndsInTime(t *testing.T) {
	f, p := providerSetup(t, policy.Enforce, time.Hour)
	const rounds = 7
	for i := range maxAsking * rounds {
		f.g.Track(f.call(fmt.Sprintf("good-%d", i)), newConn())
	}
	p.asked = nil
	f.g.WithProvider(slowProvider{p, roundLimit / 4})
	began := time.Now()
	if err := f.g.CheckTokens(context.Background()); !errors.Is(err, ErrChecksTakeLong) || time.Since(began) > roundLimit*3/2 {
		t.Fatalf("%v after %v", err, time.Since(began))
	}
	if n := len(p.asked); n == maxAsking*rounds {
		t.Fatalf("all %d asked about", n)
	}
	f.g.WithProvider(p)
	if err := f.g.CheckTokens(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := p.asked[:maxAsking*rounds]
	slices.Sort(first)
	if n := len(slices.Compact(first)); n < maxAsking*(rounds-1) {
		t.Errorf("of the first %d questions only %d were about different tokens", len(first), n)
	}
}

type slowProvider struct {
	*fakeProvider
	d time.Duration
}

func (p slowProvider) Standing(ctx context.Context, tok string, c identity.Claims) error {
	time.Sleep(p.d)
	return p.fakeProvider.Standing(ctx, tok, c)
}

func ofAnna(c identity.Claims) bool { return c.Sub == "anna" }

func (f *liveFixture) kinds(t *testing.T) string {
	t.Helper()
	var out []string
	if err := f.store.Scan(context.Background(), 0, []string{record.KindStop, record.KindSignal}, func(line []byte) error {
		h, err := record.Decode(line)
		out = append(out, h.Kind)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, " ")
}

// event accepts one that covers anna, as standing.Events does.
func (f *liveFixture) event(p *fakeProvider, jti string) bool {
	recorded := make(chan struct{})
	w := Withdrawn{Event: jti, At: t0, Recorded: recorded}
	p.mu.Lock()
	p.covered = &w
	p.mu.Unlock()
	f.g.StopCovered(ofAnna, w)
	written := f.g.RecordSignal(&record.Signal{JTI: jti, Issuer: "i", Event: identity.SessionRevoked, Subject: "anna", Before: record.Time(t0), SHA256: strings.Repeat("a", 64)}, 0)
	close(recorded)
	return written
}

// TestAnEventMeetsEveryRequest (A4 for events): one running, one decided
// before the event and tracked after it. Both stops lie behind the event.
func TestAnEventMeetsEveryRequest(t *testing.T) {
	for range 50 {
		f, p := providerSetup(t, policy.Enforce, time.Hour)
		early, late := newConn(), newConn()
		f.g.Track(f.call("good"), early)
		v := f.call("good")
		if !f.event(p, "evt") {
			t.Fatal("the signal was not written")
		}
		f.g.Track(v, late)
		for i, c := range []*fakeConn{early, late} {
			if s := c.wait(t); s.Why != WhyRevoked || s.Seq == 0 {
				t.Fatalf("request %d: %+v", i, s)
			}
		}
		if got := f.kinds(t); got != "signal stop stop" {
			t.Fatalf("written: %s", got)
		}
	}
}

// TestEnforceFindsEarlierEvents (W-1): the server only observed when the
// account was disabled.
func TestEnforceFindsEarlierEvents(t *testing.T) {
	f, p := providerSetup(t, policy.Observe, time.Hour)
	c := newConn()
	f.g.Track(f.call("good"), c)
	f.event(p, "evt")
	waitFor(t, func() bool { return len(f.stops(t)) == 1 })
	change := f.with(f.state, policy.Rule{Agent: "x", Server: "ci", Ops: []string{"y"}, Effect: policy.Allow})
	f.apply(change)
	if c.closes() != 0 {
		t.Fatal("stopped on a server that only observes")
	}
	change.State.Modes = map[string]string{"ci": policy.Enforce}
	f.apply(change)
	if s := c.wait(t); s.Why != WhyRevoked {
		t.Fatalf("%+v", s)
	}
	if s := f.stops(t); len(s) != 2 || s[0].Action != record.WouldStop || s[1].Action != record.Stopped || s[1].Source != "evt" {
		t.Fatalf("%+v", s)
	}
}

// TestAnEventWithTheJournalDown: the request stops, the agent hears that
// the record is pending, and the event is written before the stop.
func TestAnEventWithTheJournalDown(t *testing.T) {
	f, p := providerSetup(t, policy.Enforce, time.Hour)
	c := newConn()
	f.g.Track(f.call("good"), c)
	f.store.Break(errors.New("down"))
	if f.event(p, "evt") {
		t.Fatal("written without a journal")
	}
	if s := c.wait(t); s.Seq != 0 || c.closes() != 1 {
		t.Fatalf("%+v, closed %d times", s, c.closes())
	}
	if n := f.g.Unwritten(); n != 2 {
		t.Fatalf("%d records wait", n)
	}
	if err := f.g.Flush(context.Background()); err == nil {
		t.Fatal("no error")
	}
	f.store.Break(nil)
	for range 2 {
		if err := f.g.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.kinds(t); got != "signal stop" || f.g.Unwritten() != 0 {
		t.Fatalf("written: %s, %d wait", got, f.g.Unwritten())
	}
}

// TestAnEventIsWrittenOnce, whichever instances received it.
func TestAnEventIsWrittenOnce(t *testing.T) {
	f, _ := providerSetup(t, policy.Enforce, time.Hour)
	other := New(f.g.j, f.g.cat, f.g.rules, f.g.verifier, f.g.now, f.g.newID)
	sig := func() *record.Signal {
		return &record.Signal{JTI: "evt", Issuer: "i", Event: identity.SessionRevoked, Session: "s", SHA256: strings.Repeat("a", 64)}
	}
	var wg sync.WaitGroup
	for _, g := range []*Gateway{f.g, other, f.g, other} {
		wg.Go(func() {
			if !g.RecordSignal(sig(), 0) {
				t.Error("not written")
			}
		})
	}
	wg.Wait()
	if got := f.kinds(t); got != "signal" {
		t.Fatalf("written: %s", got)
	}
}
