package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// send decides a build in a session, or a GET that names the last event it
// has.
func (f *liveFixture) send(session, last string) Verdict {
	r := Request{Server: "ci", HTTPMethod: "POST", Body: []byte(build("run-tests")), SessionID: session, Authorization: "Bearer good"}
	if last != "" {
		r.HTTPMethod, r.Body, r.Resume, r.LastEvent = "GET", nil, true, last
	}
	return f.g.Decide(context.Background(), r)
}

// begin tracks a build that gave the agent an event.
func (f *liveFixture) begin(session, event string) (Verdict, *fakeConn) {
	v, c := f.send(session, ""), newConn()
	f.g.Track(v, c)
	if event != "" {
		v.Events.Add(event)
	}
	return v, c
}

func (c *fakeConn) end() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended = true
}

// TestWhoseAnswerIsFetched (W-1, T-17): the answer a GET carries on is
// found by the event, or else is any of the session's.
func TestWhoseAnswerIsFetched(t *testing.T) {
	cases := []struct {
		name, session, last string
		forward             bool
		of                  []string // the events of the calls it belongs to
	}{
		{"of a call that goes on", "s-1", "waits", true, []string{"waits"}},
		{"of a call whose connection is open", "s-1", "open", true, []string{"open"}},
		{"of a stopped call", "s-1", "stopped", false, nil},
		{"of a call that ended", "s-1", "over", true, nil},
		{"an unknown event where a call was stopped", "s-1", "invented", false, nil},
		{"an unknown event where calls go on", "s-2", "invented", false, nil},
		{"an unknown event in a third session", "s-9", "invented", false, nil},
		{"a stopped call, by way of another session", "s-9", "stopped", false, nil},
		{"a call that goes on, by way of another session", "s-9", "waits", true, []string{"waits"}},
		{"a stopped call, by way of no session", "", "stopped", false, nil},
	}
	for _, x := range cases {
		t.Run(x.name, func(t *testing.T) {
			f := liveSetup(t, policy.Enforce)
			conns := map[string]*fakeConn{}
			stopped, c := f.begin("s-1", "stopped")
			f.apply(f.with(f.state, policy.Rule{}))
			c.wait(t)
			f.g.Done(context.Background(), "ci", stopped, Outcome{Status: "unknown"})
			f.live.p.Store(f.state)
			for _, e := range [][2]string{{"s-1", "waits"}, {"s-1", "open"}, {"s-1", "over"}, {"s-2", "two"}, {"s-2", "three"}} {
				v, c := f.begin(e[0], e[1])
				conns[e[1]] = c
				held := int64(1)
				if e[1] == "over" {
					held = 0
					c.end()
				}
				if e[1] != "open" {
					f.g.Done(context.Background(), "ci", v, Outcome{Status: "unknown", Held: held})
				}
			}
			v := f.send(x.session, x.last)
			if v.Forward != x.forward || len(v.Rest) != len(x.of) {
				t.Fatalf("forward %v, of %d calls", v.Forward, len(v.Rest))
			}
			for _, e := range x.of {
				found := false
				for _, c := range v.Rest {
					found = found || c == Connection(conns[e])
				}
				if !found {
					t.Errorf("not of %q", e)
				}
			}
			if d := lastDecision(t, f.store); !x.forward && (d.Reason != record.ReasonResume || d.Effect != policy.Deny || v.Status != 403) {
				t.Errorf("%+v", d)
			}
		})
	}
}

// TestAnUnknownEventMayBeOfAnyCall of the agent on that server, whatever
// session it names; the tool server may not look at sessions.
func TestAnUnknownEventMayBeOfAnyCall(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	f.begin("s-1", "one")
	f.begin("s-2", "two")
	for _, session := range []string{"s-1", "s-9", ""} {
		if v := f.send(session, "invented"); !v.Forward || len(v.Rest) != 2 || v.RestSure {
			t.Errorf("%q: forward %v, of %d, sure %v", session, v.Forward, len(v.Rest), v.RestSure)
		}
	}
	// An event is of one answer only in its session.
	for session, sure := range map[string]bool{"s-2": true, "s-9": false, "s-1": false, "": false} {
		if v := f.send(session, "two"); len(v.Rest) != 1 || v.RestSure != sure {
			t.Errorf("%q: a known event: of %d, sure %v", session, len(v.Rest), v.RestSure)
		}
	}
}

// person verifies every token as theirs.
type person string

func (p person) Verify(context.Context, string, string) (identity.Claims, error) {
	return identity.Claims{Sub: string(p), ClientID: "deploy-bot"}, nil
}

// TestOnePersonsCallsCountForNoOther (W-2): they share the agent.
func TestOnePersonsCallsCountForNoOther(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	anna := f.send("s-1", "")
	f.g.running.leave(0, identityOf(anna.tracked.actor), maxHeld, t0)
	if v := f.send("s-1", ""); v.Forward {
		t.Error("past the bound")
	}
	f.g.running.leave(0, identityOf(record.Actor{Agent: anna.Agent, Principal: "boris"}), 1, t0)
	f.g.verifier = person("boris")
	if v := f.send("s-2", ""); !v.Forward {
		t.Errorf("boris is refused: %+v", lastDecision(t, f.store))
	}
}

// flood gives the agent more events of an answer than are kept.
func flood(v Verdict) {
	for i := range maxEventIDs {
		v.Events.Add(fmt.Sprint("later-", i))
	}
}

// TestAForgottenEventIsNotTakenForAnothers (W-1): an agent chooses how
// many events it takes, in which session and in which order.
func TestAForgottenEventIsNotTakenForAnothers(t *testing.T) {
	setup := func(first, second string) (*liveFixture, Verdict, *fakeConn, Verdict, *fakeConn) {
		f := liveSetup(t, policy.Enforce)
		v1, c1 := f.begin(first, "1")
		v2, c2 := f.begin(second, "1")
		flood(v2)
		return f, v1, c1, v2, c2
	}
	t.Run("of a call that ended", func(t *testing.T) {
		f, _, _, v2, c2 := setup("s-1", "s-2")
		c2.end()
		f.g.Done(context.Background(), "ci", v2, Outcome{Status: "ok"})
		if v := f.send("s-2", "1"); !v.Forward || v.RestSure || len(v.Rest) != 1 {
			t.Errorf("forward %v, sure %v, of %d", v.Forward, v.RestSure, len(v.Rest))
		}
	})
	t.Run("of a call that runs", func(t *testing.T) {
		for _, sessions := range [][2]string{{"s-1", "s-2"}, {"", ""}} {
			f, _, _, _, _ := setup(sessions[0], sessions[1])
			if v := f.send(sessions[1], "1"); !v.Forward || v.RestSure || len(v.Rest) != 2 {
				t.Errorf("%q: forward %v, sure %v, of %d", sessions, v.Forward, v.RestSure, len(v.Rest))
			}
		}
	})
	t.Run("of a stopped call", func(t *testing.T) {
		f := liveSetup(t, policy.Enforce)
		v, c := f.begin("s-2", "1")
		flood(v)
		f.apply(f.with(f.state, denyBuild))
		c.wait(t)
		f.live.p.Store(f.state)
		f.begin("s-1", "1")
		if v := f.send("s-2", "1"); v.Forward {
			t.Error("forwarded")
		}
		if v := f.send("s-1", "1"); !v.Forward || !v.RestSure || len(v.Rest) != 1 {
			t.Errorf("the session's own: forward %v, sure %v, of %d", v.Forward, v.RestSure, len(v.Rest))
		}
	})
}

// TestAnUnknownEventIsRefusedForAnHour after a stop, as long as a call may
// go on without a connection.
func TestAnUnknownEventIsRefusedForAnHour(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	_, c := f.begin("s-1", "1")
	f.apply(f.with(f.state, denyBuild))
	c.wait(t)
	f.live.p.Store(f.state)
	now := t0
	f.g.now = func() time.Time { return now }
	for after, want := range map[time.Duration]bool{waitsFor - time.Second: false, waitsFor: true} {
		now = t0.Add(after)
		if v := f.send("s-1", "invented"); v.Forward != want {
			t.Errorf("%v later: forward %v", after, v.Forward)
		}
		if v := f.send("s-1", "1"); v.Forward {
			t.Errorf("%v later: the stopped answer is let through", after)
		}
	}
}

// TestACallThatGoesOnIsStopped (W-1): once, although its connection ended,
// and it is gone from the running ones after that.
func TestACallThatGoesOnIsStopped(t *testing.T) {
	for _, first := range []string{"the connection ends", "the stop"} {
		t.Run(first+" first", func(t *testing.T) {
			f := liveSetup(t, policy.Enforce)
			v, c := f.begin("s-1", "")
			end := func() { f.g.Done(context.Background(), "ci", v, Outcome{Status: "unknown", Held: 1}) }
			if first == "the stop" {
				defer func() {
					end()
					if n := len(f.g.Running()); n != 0 {
						t.Errorf("%d requests run on after a stop", n)
					}
				}()
			} else {
				end()
			}
			if n := len(f.g.Running()); n != 1 {
				t.Fatalf("%d requests run", n)
			}
			for range 2 {
				f.apply(f.with(f.state, policy.Rule{}))
			}
			c.wait(t)
			if n := len(f.stops(t)); n != 1 || c.closes() != 1 {
				t.Fatalf("%d records, closed %d times", n, c.closes())
			}
		})
	}
}

// TestAStopThatCameTooLateRefusesNothing (W-2): the call had its answer.
func TestAStopThatCameTooLateRefusesNothing(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	_, c := f.begin("s-1", "")
	c.end()
	f.apply(f.with(f.state, policy.Rule{}))
	f.live.p.Store(f.state)
	if v := f.send("s-1", "any"); !v.Forward {
		t.Fatal("refused as if the call had been stopped")
	}
}

// TestFetchingTheAnswerEndsTheCall: whoever carried it on to its end.
func TestFetchingTheAnswerEndsTheCall(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	v, c := f.begin("s-1", "e")
	f.g.Done(context.Background(), "ci", v, Outcome{Status: "unknown", Held: 1})
	for _, answered := range []bool{false, true} {
		get := f.send("s-1", "e")
		f.g.Track(get, newConn())
		if answered {
			c.end()
		}
		f.g.Done(context.Background(), "ci", get, Outcome{Status: "ok"})
		if n := len(f.g.Running()); (n == 0) != answered {
			t.Fatalf("answered %v, %d requests run", answered, n)
		}
	}
}

func bare() *running {
	return &running{calls: map[string]*tracked{}, ids: map[requestID]*tracked{}, waiting: map[string]held{}}
}

func (r *running) leave(attempt int, owner string, size int64, left time.Time) {
	t := &tracked{attempt: fmt.Sprint(owner, attempt), conn: newConn(), events: &EventIDs{}, owner: owner}
	r.add(t)
	r.done(t, size, left)
}

// TestCallsWithoutAConnectionAreBounded in time, number and size. An
// agent in enforce mode cannot have one of its own forgotten.
func TestCallsWithoutAConnectionAreBounded(t *testing.T) {
	r := bare()
	for i := range maxWaiting + 10 {
		r.leave(i, "agent a", 1, t0.Add(time.Duration(i)))
		r.leave(i, "", 1, t0)
	}
	r.leave(0, "agent big", maxHeld, t0)
	r.leave(0, "agent c", 1, t0)
	for owner, want := range map[string]struct {
		n    int
		full bool
	}{"agent a": {maxWaiting + 10, true}, "": {maxWaiting, true}, "agent big": {1, true}, "agent c": {1, false}} {
		if h := r.waiting[owner]; h.n != want.n || r.full(owner, t0) != want.full {
			t.Errorf("%q: %+v, full %v", owner, h, r.full(owner, t0))
		}
	}
	get := &tracked{attempt: "get", conn: newConn(), events: &EventIDs{}, rest: []*tracked{r.calls["agent c0"]}}
	r.add(get)
	if r.full("agent a", t0.Add(2*waitsFor)) || len(r.calls) != 2 {
		t.Fatalf("%d after two hours", len(r.calls))
	}
	r.done(get, 0, t0.Add(2*waitsFor))
	if n := len(r.all(t0.Add(3*waitsFor - 1))); n != 1 {
		t.Fatalf("%d within an hour of the last fetch", n)
	}
	if n := len(r.all(t0.Add(3 * waitsFor))); n != 0 || len(r.waiting) != 0 {
		t.Fatalf("%d after it, %v", n, r.waiting)
	}
	for i := range maxPast + 5 {
		r.ended(&tracked{attempt: fmt.Sprint(i), events: &EventIDs{}}, t0)
	}
	if len(r.stopped) != maxPast {
		t.Fatalf("%d stops kept", len(r.stopped))
	}
}

// TestTooManyUnanswered (W-1): the agent's next call is refused, not one
// before it forgotten. Protocol calls and other agents go on.
func TestTooManyUnanswered(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	v, _ := f.begin("s-1", "")
	f.g.Done(context.Background(), "ci", v, Outcome{Status: "unknown", Held: maxHeld})
	if v := f.send("s-1", ""); v.Forward || v.Status != 200 {
		t.Fatalf("%+v", v)
	}
	if d := lastDecision(t, f.store); d.Reason != record.ReasonUnanswered || d.AboutTheCall() {
		t.Fatalf("%+v", d)
	}
	ping := Request{Server: "ci", HTTPMethod: "POST", Body: []byte(`{"jsonrpc":"2.0","id":2,"method":"ping"}`), SessionID: "s-1", Authorization: "Bearer good"}
	if v := f.g.Decide(context.Background(), ping); !v.Forward {
		t.Fatalf("a ping: %s", v.Body)
	} else if f.g.Track(v, newConn()); true {
		f.g.Done(context.Background(), "ci", v, Outcome{Status: "unknown", Held: 1})
	}
	if n := len(f.g.Running()); n != 1 {
		t.Fatalf("%d go on, a ping among them", n)
	}
	observe := *f.live.Current()
	observe.Modes = map[string]string{"ci": policy.Observe}
	f.live.p.Store(&observe)
	if v := f.send("s-1", ""); !v.Forward {
		t.Fatal("observe mode refused a call")
	}
}

// TestAnIDInUse (W-1): of two requests with one id a cancel may stop the
// wrong one.
func TestAnIDInUse(t *testing.T) {
	f := liveSetup(t, policy.Enforce)
	first, c := f.begin("s-1", "")
	again := func(session string) bool {
		v := f.send(session, "")
		if v.Forward {
			f.g.Track(v, newConn())
			f.g.Done(context.Background(), "ci", v, Outcome{Status: "ok"})
		}
		return v.Forward
	}
	if again("s-1") {
		t.Fatal("forwarded while the first runs")
	}
	if d := lastDecision(t, f.store); d.Reason != record.ReasonIDInUse || d.AboutTheCall() {
		t.Fatalf("%+v", d)
	}
	for range 2 {
		// Without a session ids belong to one connection each.
		if !again("s-2") || !again("") {
			t.Fatal("another session's id was refused")
		}
	}
	f.g.Done(context.Background(), "ci", first, Outcome{Status: "unknown", Held: 1})
	if again("s-1") {
		t.Fatal("forwarded while the first goes on")
	}
	f.apply(f.with(f.state, policy.Rule{}))
	c.wait(t)
	f.live.p.Store(f.state)
	if !again("s-1") {
		t.Fatal("refused after the first was stopped")
	}
	f.store.Break(errors.New("down"))
	_ = f.send("s-3", "")
	f.store.Break(nil)
	if !again("s-3") {
		t.Fatal("a call that was never forwarded keeps its id")
	}
}

// TestALongEventIDDelaysNobody (W-3): the id is the agent's choice.
func TestALongEventIDDelaysNobody(t *testing.T) {
	r := bare()
	at := placeOf("ci", "", "a")
	for range maxPast {
		p := past{place: at, events: &EventIDs{}}
		p.events.Add("x")
		r.finished, r.stopped = append(r.finished, p), append(r.stopped, past{place: placeOf("ci", "", "b"), events: p.events})
	}
	long := strings.Repeat("e", 1<<20)
	start := time.Now()
	r.restOf(at, long, t0)
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("searched for %v", d)
	}
}

func TestEventIDsAreBounded(t *testing.T) {
	var e EventIDs
	first := keyOf("first")
	e.Add("first")
	if !e.has(first) {
		t.Fatal("lost")
	}
	for i := range maxEventIDs {
		e.Add(fmt.Sprint(i))
	}
	if len(e.ids) != maxEventIDs || e.has(first) || !e.has(keyOf("0")) {
		t.Fatalf("%d ids", len(e.ids))
	}
}
