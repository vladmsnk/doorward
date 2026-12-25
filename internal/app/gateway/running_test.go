package gateway

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// fakeConn is a forwarded request without HTTP.
type fakeConn struct {
	mu       sync.Mutex
	closed   int
	ended    bool
	progress Progress
	cancel   func()
	stopped  chan Stopped
}

func newConn() *fakeConn {
	return &fakeConn{progress: Progress{Connection: record.ConnClosed, Answer: record.AnswerPartial, Messages: 3}, stopped: make(chan Stopped, 4)}
}

func (c *fakeConn) Close() (Progress, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed++
	return c.progress, !c.ended
}

func (c *fakeConn) Progress() (Progress, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.progress
	p.Connection = record.ConnLeftOpen
	return p, !c.ended
}

func (c *fakeConn) Cancel(context.Context) string {
	if c.cancel != nil {
		c.cancel()
	}
	return record.CancelSent
}

func (c *fakeConn) Stopped(s Stopped) { c.stopped <- s }

func (c *fakeConn) closes() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *fakeConn) wait(t *testing.T) Stopped {
	t.Helper()
	select {
	case s := <-c.stopped:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("not stopped")
		return Stopped{}
	}
}

// liveRules is a rule set that changes while requests run.
type liveRules struct{ p atomic.Pointer[policy.State] }

func (r *liveRules) Current() *policy.State { return r.p.Load() }
func (r *liveRules) Err() error             { return nil }

type liveFixture struct {
	fixture
	live *liveRules
	n    atomic.Int64
}

func liveSetup(t *testing.T, mode string) *liveFixture {
	t.Helper()
	f := &liveFixture{fixture: setup(t, fakeVerifier{}), live: &liveRules{}}
	f.state.Modes["ci"] = mode
	f.state.Rules = []policy.Active{{ID: "grant/0", Patch: "grant", Rule: allowBuild}}
	f.live.p.Store(f.state)
	f.g.rules = f.live
	return f
}

var (
	allowBuild = policy.Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{"triggerBuild"}, Effect: policy.Allow}
	denyBuild  = policy.Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{"triggerBuild"}, Effect: policy.Deny}
	denyOther  = policy.Rule{Agent: "support-bot", Server: "ci", Ops: []string{"triggerBuild"}, Effect: policy.Deny}
)

// with makes the change that adds a rule, or takes the grant when rule is
// empty.
func (f *liveFixture) with(s *policy.State, r policy.Rule) policy.Change {
	next := *s
	next.Version = record.HashOf(fmt.Appendf(nil, "v%d", f.n.Add(1)))
	patch := record.HashOf([]byte("patch " + next.Version))
	if r.Effect == "" {
		next.Rules = nil
	} else {
		next.Rules = append(slices.Clone(s.Rules), policy.Active{ID: patch[:12] + "/0", Patch: patch, Rule: r})
	}
	return policy.Change{State: &next, Patch: patch, At: t0.Add(-5 * time.Millisecond)}
}

// apply puts a change in force as the rules use case does: first the
// rule set, then the news of it.
func (f *liveFixture) apply(cs ...policy.Change) {
	f.live.p.Store(cs[len(cs)-1].State)
	f.g.RulesChanged(cs)
}

func (f *liveFixture) decide(t *testing.T) Verdict {
	t.Helper()
	v := f.g.Decide(context.Background(), Request{Server: "ci", HTTPMethod: "POST", Body: []byte(build("run-tests")), Authorization: "Bearer good"})
	if !v.Forward {
		t.Fatalf("not forwarded: %s", v.Body)
	}
	return v
}

func (f *liveFixture) stops(t *testing.T) []record.Stop {
	t.Helper()
	var out []record.Stop
	for _, l := range f.store.Lines() {
		var s record.Stop
		if record.DecodeAs(l, &s) == nil {
			out = append(out, s)
		}
	}
	if _, err := journal.New(f.store, time.Now).Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWithdrawalStopsOnlyWhatLostItsRight(t *testing.T) {
	observed := func(s *policy.State) *policy.State {
		next := *s
		next.Modes = map[string]string{"ci": policy.Observe}
		return &next
	}
	cases := []struct {
		name    string
		changes func(f *liveFixture) []policy.Change
		reason  string
		cause   int
	}{
		{"a deny", func(f *liveFixture) []policy.Change { return []policy.Change{f.with(f.state, denyBuild)} }, policy.ReasonDenied, 0},
		{"the grant revoked", func(f *liveFixture) []policy.Change { return []policy.Change{f.with(f.state, policy.Rule{})} }, policy.ReasonNotAllowed, 0},
		{"another agent denied", func(f *liveFixture) []policy.Change { return []policy.Change{f.with(f.state, denyOther)} }, "", 0},
		{"denied, then the deny withdrawn, read at once", func(f *liveFixture) []policy.Change {
			return []policy.Change{f.with(f.state, denyBuild), f.with(f.state, denyOther)}
		}, "", 0},
		{"the first of two patches denies", func(f *liveFixture) []policy.Change {
			a := f.with(f.state, denyBuild)
			return []policy.Change{a, f.with(a.State, denyOther)}
		}, policy.ReasonDenied, 0},
		{"denied, allowed and denied again", func(f *liveFixture) []policy.Change {
			return []policy.Change{f.with(f.state, denyBuild), f.with(f.state, denyOther), f.with(f.state, denyBuild)}
		}, policy.ReasonDenied, 2},
		{"denied in observe mode, then enforced", func(f *liveFixture) []policy.Change {
			a := f.with(observed(f.state), denyBuild)
			b := f.with(a.State, denyOther)
			b.State.Modes = map[string]string{"ci": policy.Enforce}
			return []policy.Change{a, b}
		}, policy.ReasonDenied, 1},
	}
	for _, x := range cases {
		t.Run(x.name, func(t *testing.T) {
			f := liveSetup(t, policy.Enforce)
			v, c := f.decide(t), newConn()
			f.g.Track(v, c)
			changes := x.changes(f)
			f.apply(changes...)
			if x.reason == "" {
				if c.closes() != 0 || len(f.stops(t)) != 0 {
					t.Fatal("stopped a request that is still allowed (W-2)")
				}
				return
			}
			got := c.wait(t)
			stops := f.stops(t)
			if len(stops) != 1 || c.closes() != 1 {
				t.Fatalf("%d records, closed %d times", len(stops), c.closes())
			}
			s, cause := stops[0], changes[x.cause]
			if s.Action != record.Stopped || s.Cause != record.CausePatch || s.Source != cause.Patch || s.Rules != cause.State.Version ||
				s.Reason != x.reason || s.Attempt != v.Attempt || s.MS != 5 || s.Withdrawn != record.Time(cause.At) || s.At != record.Time(t0) ||
				s.Connection != record.ConnClosed || s.Cancel != record.CancelSent || s.Answer != record.AnswerPartial || s.Messages != 3 {
				t.Errorf("record %+v", s)
			}
			if got != (Stopped{Why: WhyRevoked, Attempt: v.Attempt, Seq: s.Seq}) {
				t.Errorf("the agent is told %+v, the record is %d", got, s.Seq)
			}
		})
	}
}

func TestStoppedOnceAndNeverAfterItEnded(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	v, c := f.decide(t), newConn()
	f.g.Track(v, c)
	first := f.with(f.state, denyBuild)
	f.apply(first)
	f.apply(f.with(first.State, denyBuild))
	c.wait(t)
	if c.closes() != 1 {
		t.Fatalf("closed %d times", c.closes())
	}
	// Ended between the check and the stop: the adapter says so.
	f.live.p.Store(f.state)
	v, late := f.decide(t), newConn()
	late.ended = true
	f.g.Track(v, late)
	f.apply(f.with(f.state, denyBuild))
	// Ended before the change: no longer tracked.
	f.live.p.Store(f.state)
	v, gone := f.decide(t), newConn()
	f.g.Track(v, gone)
	f.g.Done(context.Background(), "ci", v, Outcome{Status: "ok"})
	f.apply(f.with(f.state, denyBuild))
	if gone.closes() != 0 {
		t.Fatal("a request that ended was closed")
	}
	if n := len(f.stops(t)); n != 1 {
		t.Fatalf("%d stop records", n)
	}
}

func TestObserveRecordsWhatWouldStopOnce(t *testing.T) {
	f := liveSetup(t, policy.Observe)
	v, c := f.decide(t), newConn()
	f.g.Track(v, c)
	a := f.with(f.state, denyBuild)
	f.apply(a)
	f.apply(f.with(a.State, denyOther))
	waitFor(t, func() bool { return len(f.stops(t)) == 1 })
	s := f.stops(t)[0]
	if s.Action != record.WouldStop || s.Connection != record.ConnLeftOpen || s.Cancel != record.CancelNotNeeded || c.closes() != 0 {
		t.Fatalf("%+v, closed %d", s, c.closes())
	}
	// Turning enforce mode on now stops it: it was allowed when it began.
	b := f.with(a.State, denyOther)
	b.State.Modes = map[string]string{"ci": policy.Enforce}
	f.apply(b)
	c.wait(t)
	if st := f.stops(t); len(st) != 2 || st[1].Action != record.Stopped || st[1].Source != b.Patch {
		t.Fatalf("%+v", st)
	}
}

func TestDeniedInObserveModeIsNotAWithdrawal(t *testing.T) {
	f := liveSetup(t, policy.Observe)
	f.state.Rules = nil
	v, c := f.decide(t), newConn()
	f.g.Track(v, c)
	a := f.with(f.state, denyBuild)
	a.State.Modes = map[string]string{"ci": policy.Enforce}
	f.apply(a)
	time.Sleep(20 * time.Millisecond)
	if c.closes() != 0 || len(f.stops(t)) != 0 {
		t.Fatal("a request that never had the right was treated as one that lost it")
	}
}

func TestAlwaysEnforcedServerIsStoppedInObserveMode(t *testing.T) {
	f := liveSetup(t, policy.Observe)
	f.g.AlwaysEnforce("ci")
	v, c := f.decide(t), newConn()
	f.g.Track(v, c)
	f.apply(f.with(f.state, denyBuild))
	c.wait(t)
	if s := f.stops(t); len(s) != 1 || s[0].Action != record.Stopped {
		t.Fatalf("%+v", s)
	}
}

// TestA4PatchBetweenDecisionAndForwarding: a withdrawal that lands at any
// point between the decision and the tracking still stops the request.
func TestA4PatchBetweenDecisionAndForwarding(t *testing.T) {
	const rounds = 1000
	f := liveSetup(t, policy.Enforce)
	between := 0
	for i := range rounds {
		f.live.p.Store(f.state)
		deny := f.with(f.state, denyBuild)
		c := newConn()
		done := make(chan struct{})
		start := make(chan struct{})
		go func() {
			defer close(done)
			<-start
			for range i % 40 {
				_ = record.HashOf([]byte("a moment"))
			}
			f.apply(deny)
		}()
		close(start)
		v := f.g.Decide(context.Background(), Request{Server: "ci", HTTPMethod: "POST", Body: []byte(build("run-tests")), Authorization: "Bearer good"})
		if v.Forward {
			between++
			f.g.Track(v, c)
		}
		<-done
		if v.Forward {
			c.wait(t)
			f.g.Done(context.Background(), "ci", v, Outcome{Status: "unknown"})
		}
	}
	if between < rounds/20 {
		t.Fatalf("the patch came after the decision in only %d of %d rounds: the gap was hardly tested", between, rounds)
	}
	t.Logf("%d of %d withdrawals came after the decision, all stopped", between, rounds)
}

func TestA4EveryOrderOfTheSteps(t *testing.T) {
	for _, steps := range []string{"decide store tell track", "decide store track tell", "decide track store tell", "store decide tell track"} {
		t.Run(steps, func(t *testing.T) {
			f := liveSetup(t, policy.Enforce)
			deny, c := f.with(f.state, denyBuild), newConn()
			var v Verdict
			for _, s := range strings.Fields(steps) {
				switch s {
				case "decide":
					v = f.g.Decide(context.Background(), Request{Server: "ci", HTTPMethod: "POST", Body: []byte(build("run-tests")), Authorization: "Bearer good"})
				case "store":
					f.live.p.Store(deny.State)
				case "tell":
					f.g.RulesChanged([]policy.Change{deny})
				case "track":
					if v.Forward {
						f.g.Track(v, c)
					}
				}
			}
			if v.Forward {
				c.wait(t)
			} else if steps[:5] != "store" {
				t.Fatal("refused before the patch was in force")
			}
		})
	}
}

// lateRules hands out a rule set that is replaced at that very moment.
type lateRules struct {
	Rules
	replace func()
}

func (r *lateRules) Current() *policy.State {
	s := r.Rules.Current()
	if replace := r.replace; replace != nil {
		r.replace = nil
		replace()
	}
	return s
}

func TestA4PatchWhileTheRuleSetIsRead(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	deny := f.with(f.state, denyBuild)
	f.g.rules = &lateRules{Rules: f.live, replace: func() { f.apply(deny) }}
	v, c := f.decide(t), newConn()
	f.g.Track(v, c)
	c.wait(t)
}

// TestNewsThatIsOutdatedStopsNothing (W-2): the deny was lifted before
// word of it came, and the call was decided after that.
func TestNewsThatIsOutdatedStopsNothing(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	denied, lifted := f.with(f.state, denyBuild), f.with(f.state, denyOther)
	f.live.p.Store(lifted.State)
	c := newConn()
	f.g.Track(f.decide(t), c)
	f.g.RulesChanged([]policy.Change{denied})
	f.g.RulesChanged([]policy.Change{lifted})
	if c.closes() != 0 {
		t.Error("stopped, although the rules in force allow it")
	}
	f.apply(denied)
	c.wait(t)
}

func TestA8JournalDownStopsFirstAndRecordsLater(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	v, c := f.decide(t), newConn()
	f.g.Track(v, c)
	f.store.Break(errors.New("down"))
	f.apply(f.with(f.state, denyBuild))
	if s := c.wait(t); s.Seq != 0 || s.Attempt != v.Attempt {
		t.Fatalf("told %+v", s)
	}
	if c.closes() != 1 || f.g.Unwritten() != 1 {
		t.Fatalf("closed %d, waiting %d", c.closes(), f.g.Unwritten())
	}
	if err := f.g.Flush(context.Background()); err == nil || f.g.Unwritten() != 1 {
		t.Fatalf("%v, waiting %d", err, f.g.Unwritten())
	}
	f.store.Break(nil)
	if err := f.g.Flush(context.Background()); err != nil || f.g.Unwritten() != 0 {
		t.Fatalf("%v, waiting %d", err, f.g.Unwritten())
	}
	if s := f.stops(t); len(s) != 1 || s[0].Attempt != v.Attempt || s[0].MS != 5 {
		t.Fatalf("%+v", s)
	}
}

// slowScan reads a few records in the time there is.
type slowScan struct {
	journal.Store
	reads int
}

func (s *slowScan) Scan(ctx context.Context, after int64, kinds []string, fn func([]byte) error) error {
	left := 3
	return s.Store.Scan(ctx, after, kinds, func(line []byte) error {
		if left--; left < 0 {
			return context.DeadlineExceeded
		}
		s.reads++
		return fn(line)
	})
}

// TestFlushGetsThroughALongJournal (W-4): each try goes on where the last
// one ended.
func TestFlushGetsThroughALongJournal(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	store := &slowScan{Store: f.store}
	f.g.stops = journal.New(store, time.Now)
	for i := range 10 {
		if err := f.g.stops.Append(context.Background(), &record.Stop{Attempt: fmt.Sprint(i), Action: record.Stopped}); err != nil {
			t.Fatal(err)
		}
	}
	f.g.unwritten = []unwritten{{rec: &record.Stop{Attempt: "new", Action: record.WouldStop}}}
	for range 4 {
		_ = f.g.Flush(context.Background())
	}
	if f.g.Unwritten() != 0 || store.reads != 10 || len(f.stops(t)) != 11 {
		t.Fatalf("%d wait, %d read, %d stops", f.g.Unwritten(), store.reads, len(f.stops(t)))
	}
}

// TestFlushDoesNotRecordAStopTwice: an append that reported a failure
// may have reached the journal.
func TestFlushDoesNotRecordAStopTwice(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	rec := &record.Stop{Attempt: "aa", Action: record.Stopped}
	other := &record.Stop{Attempt: "bb", Action: record.Stopped}
	j := journal.New(f.store, time.Now)
	if err := j.Append(context.Background(), &record.Stop{Attempt: "aa", Action: record.Stopped}); err != nil {
		t.Fatal(err)
	}
	f.g.unwritten = []unwritten{{rec: rec}, {rec: other}}
	if err := f.g.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := f.stops(t); len(s) != 2 || s[0].Attempt != "aa" || s[1].Attempt != "bb" {
		t.Fatalf("%+v", s)
	}
}

// TestA7UnrelatedPatchesStopNothing: 1,000 running requests, 100 patches
// about other agents.
func TestA7UnrelatedPatchesStopNothing(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	conns := make([]*fakeConn, 1000)
	for i := range conns {
		conns[i] = newConn()
		f.g.Track(f.decide(t), conns[i])
	}
	s := f.state
	for range 100 {
		c := f.with(s, denyOther)
		s = c.State
		f.apply(c)
	}
	for i, c := range conns {
		if c.closes() != 0 {
			t.Fatalf("request %d was stopped", i)
		}
	}
	if n := len(f.stops(t)); n != 0 {
		t.Fatalf("%d stop records", n)
	}
}

// TestAStoppedAnswerCannotBeResumed (T-17): the agent asks for what it
// missed, in the session the stop was in.
func TestAStoppedAnswerCannotBeResumed(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	ask := func(session string, resume bool) Verdict {
		return f.g.Decide(context.Background(), Request{Server: "ci", HTTPMethod: "GET", SessionID: session, Resume: resume, Authorization: "Bearer good"})
	}
	if v := ask("s-1", true); !v.Forward {
		t.Fatal("a resume in a session without a stop was refused")
	}
	v := f.g.Decide(context.Background(), Request{Server: "ci", HTTPMethod: "POST", Body: []byte(build("run-tests")), SessionID: "s-1", Authorization: "Bearer good"})
	c := newConn()
	f.g.Track(v, c)
	f.apply(f.with(f.state, policy.Rule{}))
	c.wait(t)
	if v := ask("s-1", true); v.Forward || v.Status != 403 {
		t.Fatalf("resumed: %+v", v)
	}
	if d := lastDecision(t, f.store); d.Reason != record.ReasonResume || d.Effect != policy.Deny || d.Forwarded {
		t.Fatalf("%+v", d)
	}
	// The event may be of the stopped answer whatever session is named.
	for name, v := range map[string]Verdict{"another session": ask("s-2", true), "no session": ask("", true)} {
		if v.Forward {
			t.Errorf("resumed by way of %s", name)
		}
	}
	if v := ask("s-1", false); !v.Forward {
		t.Error("a new stream was refused")
	}
	observe := *f.live.Current()
	observe.Modes = map[string]string{"ci": policy.Observe}
	f.live.p.Store(&observe)
	if v := ask("s-1", true); !v.Forward {
		t.Error("observe mode refused a call")
	}
}

// TestA14CheckingAThousandRequests: with 200 rules in force, a patch is
// checked against 1,000 running requests within 100 ms, and tracking a
// request beside them costs far less than the millisecond allowed. Other
// programs on the machine can only add time, so one good round of three
// shows it.
func TestA14CheckingAThousandRequests(t *testing.T) {
	for range 3 {
		checked, closed, added := checkAThousand(t)
		t.Logf("1,000 requests checked in %v, checked and closed in %v; tracking adds %v at p99", checked, closed, added)
		if checked <= 100*time.Millisecond && closed <= 100*time.Millisecond && added <= time.Millisecond {
			return
		}
	}
	t.Error("more than 100 ms, or more than 1 ms per request, three times")
}

func checkAThousand(t *testing.T) (checked, closed, added time.Duration) {
	f := liveSetup(t, policy.Enforce)
	for i := range 199 {
		r := denyOther
		r.Agent = fmt.Sprintf("agent-%d", i)
		f.state.Rules = append(f.state.Rules, policy.Active{ID: fmt.Sprintf("other/%d", i), Rule: r})
	}
	for range 1000 {
		f.g.Track(f.decide(t), newConn())
	}
	unrelated, deny := f.with(f.state, denyOther), f.with(f.state, denyBuild)
	var costs []time.Duration
	for range 500 {
		v, c := f.decide(t), newConn()
		start := time.Now()
		f.g.running.mark()
		f.g.Track(v, c)
		f.g.running.remove(v.tracked)
		costs = append(costs, time.Since(start))
	}
	slices.Sort(costs)
	start := time.Now()
	f.apply(unrelated)
	checked = time.Since(start)
	start = time.Now()
	f.apply(deny)
	closed = time.Since(start)
	waitFor(t, func() bool { return len(f.stops(t)) == 1000 })
	return checked, closed, costs[len(costs)*99/100]
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("did not happen")
}
