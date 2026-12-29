package policy

import (
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
)

// TestAModelOnlyNarrows (R-3): no verdict, known or not, opens a call.
func TestAModelOnlyNarrows(t *testing.T) {
	refused := []string{ReasonNotAllowed, ReasonDenied, ReasonNotVerified, ReasonUnreadable, ReasonArgsInexact, ReasonObjectBad, ReasonNotRead}
	for _, verdict := range []string{VerdictPass, VerdictDeny, VerdictAsk, VerdictFailed, "", "allow", "ALLOW", "yes"} {
		for _, onFailure := range []string{ReviewFailurePass, ReviewFailureClose, ""} {
			for _, reason := range refused {
				d := Decision{Effect: Deny, Reason: reason, Enforced: true}
				if got := Reviewed(d, verdict, onFailure); got.Effect != Deny || got.Reason != reason {
					t.Errorf("%q changed a refusal: %+v", verdict, got)
				}
			}
			allowed := Decision{Effect: Allow, Rule: "a/0", Reason: ReasonAllowed, Enforced: true}
			got := Reviewed(allowed, verdict, onFailure)
			passes := verdict == VerdictPass || (verdict == VerdictFailed && onFailure == ReviewFailurePass)
			if (got.Effect == Allow) != passes {
				t.Errorf("verdict %q, on failure %q: %+v", verdict, onFailure, got)
			}
		}
	}
}

func TestApproved(t *testing.T) {
	c := call("issue_write:update", catalog.Write)
	c.Tool, c.Grade, c.Person = "issue_write", "verified", "anna"
	yes := Approval{Agent: c.Agent, Person: "anna", Server: "ci", Tool: "issue_write", Args: "aa"}
	s := Genesis()
	s.Approvals = []ActiveApproval{{Approval: yes, Expires: now.Add(time.Minute)}}
	with := func(f func(*Call)) Call {
		other := c
		f(&other)
		return other
	}
	for _, x := range []struct {
		name string
		c    Call
		args string
		at   time.Time
		want bool
	}{
		{"the same call", c, "aa", now, true},
		{"other arguments", c, "ab", now, false},
		{"arguments without a hash", c, "", now, false},
		{"for another person", with(func(c *Call) { c.Person = "boris" }), "aa", now, false},
		{"by another agent", with(func(c *Call) { c.Agent = "x" }), "aa", now, false},
		{"another tool", with(func(c *Call) { c.Tool = "x" }), "aa", now, false},
		{"on another server", with(func(c *Call) { c.Server = "x" }), "aa", now, false},
		{"an agent nobody verified", with(func(c *Call) { c.Grade = "asserted" }), "aa", now, false},
		{"too late", c, "aa", now.Add(time.Minute), false},
	} {
		if s.Approved(x.c, x.args, x.at) != x.want {
			t.Errorf("%s", x.name)
		}
	}
	if d := Decide(c, s, now); d.Effect != Deny {
		t.Error("an approval opened a call that no rule allows")
	}
}
