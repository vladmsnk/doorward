package policy

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
)

var now = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

func state(rules ...Rule) *State {
	s := Genesis()
	for i, r := range rules {
		s.Rules = append(s.Rules, Active{ID: "p/" + string(rune('0'+i)), Rule: r})
	}
	return s
}

func call(op, tier string) Call {
	return Call{Agent: "deploy-bot", Grade: "asserted", Server: "ci", Target: catalog.Target{Op: op, Tier: tier}, Readable: true, ArgsExact: true}
}

func TestSteps(t *testing.T) {
	allowBuild := Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{"triggerBuild"}, Objects: []string{"run-tests"}, Effect: Allow}
	allowAll := Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{Any}, Effect: Allow}
	denyBuild := Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{"triggerBuild"}, Effect: Deny}
	withObj := func(c Call, o string) Call { c.Object, c.HasObject = o, true; return c }
	unreadable := call("", catalog.Unconfirmed)
	unreadable.Readable = false
	inexact := call("triggerBuild", catalog.Write)
	inexact.ArgsExact = false
	cases := []struct {
		name   string
		s      *State
		c      Call
		effect string
		reason string
	}{
		{"unreadable", state(allowAll), unreadable, Deny, ReasonUnreadable},
		{"protocol with no rules", state(), call("rpc:tools/list", catalog.Protocol), Allow, ReasonProtocol},
		{"inexact numbers", state(allowAll), inexact, Deny, ReasonArgsInexact},
		{"invalid object", state(allowAll), Call{Agent: "deploy-bot", Server: "ci", Target: catalog.Target{Op: "triggerBuild", Tier: catalog.Write}, Readable: true, ArgsExact: true, Invalid: ReasonObjectBad}, Deny, ReasonObjectBad},
		{"default deny (R-1)", state(), call("getJobs", catalog.Read), Deny, ReasonNotAllowed},
		{"allowed", state(allowAll), call("getJobs", catalog.Read), Allow, ReasonAllowed},
		{"deny wins (R-2)", state(allowAll, denyBuild), withObj(call("triggerBuild", catalog.Write), "run-tests"), Deny, ReasonDenied},
		{"object in list", state(allowBuild), withObj(call("triggerBuild", catalog.Write), "run-tests"), Allow, ReasonAllowed},
		{"object not in list", state(allowBuild), withObj(call("triggerBuild", catalog.Write), "deploy-prod"), Deny, ReasonNotAllowed},
		{"no object for an object rule", state(allowBuild), call("triggerBuild", catalog.Write), Deny, ReasonNotAllowed},
		{"wildcard does not open critical", state(allowAll), call("deleteJob", catalog.Critical), Deny, ReasonNotAllowed},
		{"wildcard does not open unconfirmed (R-10)", state(allowAll), call("newTool", catalog.Unconfirmed), Deny, ReasonNotAllowed},
		{"named critical opens", state(Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{"deleteJob"}, Effect: Allow}), call("deleteJob", catalog.Critical), Allow, ReasonAllowed},
		{"other agent", state(Rule{Agent: "report-bot", Server: "ci", Ops: []string{Any}, Effect: Allow}), call("getJobs", catalog.Read), Deny, ReasonNotAllowed},
		{"other server", state(Rule{Agent: "deploy-bot", Server: "crm", Ops: []string{Any}, Effect: Allow}), call("getJobs", catalog.Read), Deny, ReasonNotAllowed},
		{"any agent", state(Rule{Agent: Any, Server: "ci", Ops: []string{"getJobs"}, Effect: Allow}), call("getJobs", catalog.Read), Allow, ReasonAllowed},
		{"watch decides nothing", state(Rule{Agent: Any, Server: "ci", Ops: []string{Any}, Effect: Watch}), call("getJobs", catalog.Read), Deny, ReasonNotAllowed},
	}
	for _, c := range cases {
		d := Decide(c.c, c.s, now)
		if d.Effect != c.effect || d.Reason != c.reason {
			t.Errorf("%s: got %s %s", c.name, d.Effect, d.Reason)
		}
	}
}

func TestWatchAndExpiry(t *testing.T) {
	s := state(Rule{Agent: Any, Server: "ci", Ops: []string{Any}, Effect: Allow})
	s.Rules = append(s.Rules,
		Active{ID: "w/0", Rule: Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{"getJobs"}, Effect: Watch}},
		Active{ID: "d/0", Rule: Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{Any}, Effect: Deny}, Expires: now.Add(time.Hour)})
	d := Decide(call("getJobs", catalog.Read), s, now)
	if d.Effect != Deny || d.Rule != "d/0" || len(d.Watch) != 1 || d.Watch[0] != "w/0" {
		t.Fatalf("%+v", d)
	}
	if d := Decide(call("getJobs", catalog.Read), s, now.Add(time.Hour)); d.Effect != Allow {
		t.Fatalf("expired deny still applies: %+v", d)
	}
}

func TestEnforceNeedsVerifiedIdentity(t *testing.T) {
	s := state(Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{"getJobs"}, Effect: Allow})
	s.Modes["ci"] = Enforce
	if d := Decide(call("getJobs", catalog.Read), s, now); d.Effect != Deny || d.Reason != ReasonNotVerified || !d.Enforced {
		t.Fatalf("%+v", d)
	}
	c := call("getJobs", catalog.Read)
	c.Grade = "verified"
	if d := Decide(c, s, now); d.Effect != Allow || !d.Enforced {
		t.Fatalf("%+v", d)
	}
	if d := Decide(call("rpc:initialize", catalog.Protocol), s, now); d.Effect != Allow {
		t.Fatalf("protocol needs no token: %+v", d)
	}
	if s.Mode("crm") != Observe {
		t.Fatal("default mode")
	}
}

func randomRule(r *rand.Rand) Rule {
	pick := func(xs ...string) string { return xs[r.IntN(len(xs))] }
	rule := Rule{Agent: pick("a", "b", Any), Server: pick("s1", "s2"), Ops: []string{pick("x", "y", "z", Any)}, Effect: pick(Allow, Deny, Watch)}
	if r.IntN(3) == 0 {
		rule.Objects = []string{pick("o1", "o2")}
	}
	return rule
}

func randomCall(r *rand.Rand) Call {
	pick := func(xs ...string) string { return xs[r.IntN(len(xs))] }
	c := Call{Agent: pick("a", "b"), Grade: pick("asserted", "verified"), Server: pick("s1", "s2"), Target: catalog.Target{Op: pick("x", "y", "z"),
		Tier: pick(catalog.Read, catalog.Write, catalog.Critical, catalog.Unconfirmed)}, Readable: true, ArgsExact: true}
	if r.IntN(2) == 0 {
		c.Object, c.HasObject = pick("o1", "o2"), true
	}
	if r.IntN(3) == 0 {
		c.Also = []catalog.Target{{Op: pick("x", "y"), Tier: catalog.Write, Object: "o1", HasObject: true}}
	}
	return c
}

func TestProperties(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 9))
	for i := 0; i < 5000; i++ {
		s := Genesis()
		for j := 0; j < r.IntN(6); j++ {
			s.Rules = append(s.Rules, Active{ID: "r", Rule: randomRule(r)})
		}
		if r.IntN(2) == 0 {
			s.Modes["s1"] = Enforce
		}
		c := randomCall(r)
		before := Decide(c, s, now)
		if again := Decide(c, s, now); again.Effect != before.Effect || again.Reason != before.Reason {
			t.Fatal("not deterministic (R-4)")
		}
		extra := randomRule(r)
		more := *s
		more.Rules = append(append([]Active{}, s.Rules...), Active{ID: "new", Rule: extra})
		after := Decide(c, &more, now)
		if extra.Effect == Deny && before.Effect == Deny && after.Effect == Allow {
			t.Fatalf("a deny opened a call: %+v %+v", extra, c)
		}
		if extra.Effect == Allow && before.Effect == Allow && after.Effect == Deny {
			t.Fatalf("an allow closed a call: %+v %+v", extra, c)
		}
		if extra.Effect == Watch && after.Effect != before.Effect {
			t.Fatalf("a watch rule changed a decision")
		}
		if len(s.Rules) == 0 && before.Effect != Deny {
			t.Fatal("empty rule set allowed a call (R-1)")
		}
	}
}

// TestDenyOfEverythingEndsStreams (A12): only such a deny, and only the
// two calls that hold a stream open.
func TestDenyOfEverythingEndsStreams(t *testing.T) {
	all := Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{Any}, Effect: Deny}
	with := func(f func(*Rule)) Rule {
		r := all
		f(&r)
		return r
	}
	cases := []struct {
		name   string
		rule   Rule
		denied bool
	}{
		{"everything on the server", all, true},
		{"everything, for every agent", with(func(r *Rule) { r.Agent = Any }), true},
		{"everything among named operations", with(func(r *Rule) { r.Ops = []string{"getJobs", Any} }), true},
		{"everything on one object", with(func(r *Rule) { r.Objects = []string{"run-tests"} }), false},
		{"named operations", with(func(r *Rule) { r.Ops = []string{"getJobs", "rpc:stream", "rpc:subscriptions/listen"} }), false},
		{"another agent", with(func(r *Rule) { r.Agent = "support-bot" }), false},
		{"another server", with(func(r *Rule) { r.Server = "crm" }), false},
		{"everything watched", with(func(r *Rule) { r.Effect = Watch }), false},
		{"everything allowed", with(func(r *Rule) { r.Effect = Allow }), false},
	}
	for _, x := range cases {
		s := Genesis()
		s.Modes["ci"], s.Rules = Enforce, []Active{{ID: "d/0", Rule: x.rule}}
		for op, stream := range map[string]bool{"rpc:stream": true, "rpc:subscriptions/listen": true, "rpc:tools/list": false,
			"rpc:initialize": false, "rpc:ping": false, "rpc:session_end": false, "rpc:response": false, "rpc:notifications/cancelled": false} {
			c := call(op, catalog.Protocol)
			want := Decision{Effect: Allow, Reason: ReasonProtocol}
			if x.denied && stream {
				want = Decision{Effect: Deny, Rule: "d/0", Reason: ReasonDenied}
			}
			if d := Decide(c, s, now); d.Effect != want.Effect || d.Rule != want.Rule || d.Reason != want.Reason {
				t.Errorf("%s, %s: %+v", x.name, op, d)
			}
			if _, stop := Withdrawn(c, s, now, now); stop != (x.denied && stream) {
				t.Errorf("%s, %s: running, stopped %v", x.name, op, stop)
			}
		}
	}
	expired := Genesis()
	expired.Rules = []Active{{ID: "d/0", Rule: all, Expires: now.Add(-time.Second)}}
	if d := Decide(call("rpc:stream", catalog.Protocol), expired, now); d.Effect != Allow {
		t.Errorf("a deny that has run out: %+v", d)
	}
}

func TestWithdrawn(t *testing.T) {
	started := now.Add(-time.Hour)
	allow := Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{"triggerBuild"}, Effect: Allow}
	deny := Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{"triggerBuild"}, Effect: Deny}
	c := call("triggerBuild", catalog.Write)
	c.Grade = "verified"
	enforced := func(rules ...Active) *State {
		s := Genesis()
		s.Modes["ci"], s.Rules = Enforce, rules
		return s
	}
	observed := enforced(Active{ID: "a/0", Rule: allow}, Active{ID: "d/0", Rule: deny})
	observed.Modes["ci"] = Observe
	cases := []struct {
		name     string
		s        *State
		stop     bool
		effect   string
		reason   string
		deciding string
	}{
		{"still allowed", enforced(Active{ID: "a/0", Rule: allow}), false, Allow, ReasonAllowed, "a/0"},
		{"denied", enforced(Active{ID: "a/0", Rule: allow}, Active{ID: "d/0", Rule: deny}), true, Deny, ReasonDenied, "d/0"},
		{"denied for a while", enforced(Active{ID: "a/0", Rule: allow}, Active{ID: "d/0", Rule: deny, Expires: now.Add(time.Minute)}), true, Deny, ReasonDenied, "d/0"},
		{"the deny has run out", enforced(Active{ID: "a/0", Rule: allow}, Active{ID: "d/0", Rule: deny, Expires: now.Add(-time.Minute)}), false, Allow, ReasonAllowed, "a/0"},
		{"the grant was revoked", enforced(), true, Deny, ReasonNotAllowed, ""},
		{"the grant expired during the call (A6)", enforced(Active{ID: "a/0", Rule: allow, Expires: now.Add(-time.Minute)}), false, Allow, ReasonAllowed, "a/0"},
		{"observe mode finds it and stops nothing", observed, false, Deny, ReasonDenied, "d/0"},
	}
	for _, x := range cases {
		d, stop := Withdrawn(c, x.s, started, now)
		if stop != x.stop || d.Effect != x.effect || d.Reason != x.reason || d.Rule != x.deciding {
			t.Errorf("%s: stop %v, %+v", x.name, stop, d)
		}
	}
}

// TestTimeAloneWithdrawsNothing: whatever the rules and their expiry, a
// call allowed when it started is never withdrawn under the same rules
// (W-2), and at the start itself the second decision is the first.
func TestTimeAloneWithdrawsNothing(t *testing.T) {
	r := rand.New(rand.NewPCG(11, 13))
	allowed := 0
	for range 30000 {
		s := Genesis()
		s.Modes["s1"] = Enforce
		for range r.IntN(8) {
			a := Active{ID: "r", Rule: randomRule(r)}
			if r.IntN(2) == 0 {
				a.Expires = now.Add(time.Duration(r.IntN(120)-60) * time.Minute)
			}
			s.Rules = append(s.Rules, a)
		}
		c := randomCall(r)
		first := Decide(c, s, now)
		same, _ := Withdrawn(c, s, now, now)
		if same.Effect != first.Effect || same.Reason != first.Reason || same.Rule != first.Rule {
			t.Fatalf("decided again at once: %+v, first %+v", same, first)
		}
		if first.Effect != Allow {
			continue
		}
		allowed++
		if d, stop := Withdrawn(c, s, now, now.Add(time.Duration(r.IntN(180))*time.Minute)); stop || d.Effect != Allow {
			t.Fatalf("time alone withdrew a call: %+v\n%+v\n%+v", d, c, s.Rules)
		}
	}
	if allowed < 1000 {
		t.Fatalf("only %d allowed calls: the property was hardly tested", allowed)
	}
}
