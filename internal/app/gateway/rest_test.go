package gateway

import (
	"context"
	"fmt"
	"testing"
	"time"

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
		{"an unknown event where calls go on", "s-2", "invented", true, []string{"two", "three"}},
		{"an unknown event where nothing was", "s-9", "invented", true, nil},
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
				if e[1] == "over" {
					c.end()
				}
				if e[1] != "open" {
					f.g.Done(context.Background(), "ci", v, Outcome{Status: "unknown", GoesOn: e[1] != "over"})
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

// TestACallThatGoesOnIsStopped (W-1): once, although its connection ended,
// and it is gone from the running ones after that.
func TestACallThatGoesOnIsStopped(t *testing.T) {
	for _, first := range []string{"the connection ends", "the stop"} {
		t.Run(first+" first", func(t *testing.T) {
			f := liveSetup(t, policy.Enforce)
			v, c := f.begin("s-1", "")
			end := func() { f.g.Done(context.Background(), "ci", v, Outcome{Status: "unknown", GoesOn: true}) }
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
	f.g.Done(context.Background(), "ci", v, Outcome{Status: "unknown", GoesOn: true})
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

// TestCallsWithoutAConnectionAreBounded in time and number, but never one
// whose answer is being fetched.
func TestCallsWithoutAConnectionAreBounded(t *testing.T) {
	r := running{calls: map[string]*tracked{}}
	for i := range maxWaiting + 10 {
		c := &tracked{attempt: fmt.Sprint(i), conn: newConn(), events: &EventIDs{}}
		r.add(c)
		c.waiting, c.left = i < maxWaiting, t0.Add(time.Duration(i))
		if i >= maxWaiting {
			r.done(c, true, c.left)
		}
	}
	if r.calls["9"] != nil || r.calls["10"] == nil || len(r.calls) != maxWaiting {
		t.Fatalf("%d kept, not the last", len(r.calls))
	}
	get := &tracked{attempt: "get", conn: newConn(), events: &EventIDs{}, rest: []*tracked{r.calls["10"]}}
	r.add(get)
	if n := len(r.all(t0.Add(2 * waitsFor))); n != 2 {
		t.Fatalf("%d after two hours", n)
	}
	r.done(get, false, t0.Add(2*waitsFor))
	if n := len(r.all(t0.Add(3*waitsFor - 1))); n != 1 {
		t.Fatalf("%d within an hour of the last fetch", n)
	}
	if n := len(r.all(t0.Add(3 * waitsFor))); n != 0 {
		t.Fatalf("%d after it", n)
	}
	for i := range maxPast + 5 {
		r.ended(&tracked{attempt: fmt.Sprint(i), events: &EventIDs{}})
	}
	if len(r.stopped) != maxPast {
		t.Fatalf("%d stops kept", len(r.stopped))
	}
}

func TestEventIDsAreBounded(t *testing.T) {
	var e EventIDs
	long := string(make([]byte, 1<<20))
	e.Add(long)
	if !e.has(long) || len(e.ids[0]) > 64 {
		t.Fatal("a long id is lost or kept whole")
	}
	for i := range maxEventIDs {
		e.Add(fmt.Sprint(i))
	}
	if len(e.ids) != maxEventIDs || e.has(long) || !e.has("0") {
		t.Fatalf("%d ids", len(e.ids))
	}
}
