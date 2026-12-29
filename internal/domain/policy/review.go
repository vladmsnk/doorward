package policy

import (
	"math"
	"slices"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/identity"
)

// Verdicts of a model asked about a call the rules allow
// (spec/checker.md).
const (
	VerdictPass   = "pass"
	VerdictDeny   = "deny"
	VerdictAsk    = "ask"
	VerdictFailed = "failed"

	ReasonModelDenied  = "denied_by_model"
	ReasonNeedsPerson  = "needs_person"
	ReasonNoModel      = "model_unavailable"
	ReviewFailurePass  = "pass"
	ReviewFailureClose = "deny"
)

// Approval is a person's yes to one exact call: these arguments, by this
// agent for this person.
type Approval struct {
	Agent  string `json:"agent"`
	Person string `json:"person,omitempty"`
	Server string `json:"server"`
	Tool   string `json:"tool"`
	Args   string `json:"args"`
}

type ActiveApproval struct {
	Approval
	Patch   string
	Expires time.Time
}

// Approved reports whether a person said yes to exactly this call.
func (s *State) Approved(c Call, args string, now time.Time) bool {
	asked := Approval{Agent: c.Agent, Person: c.Person, Server: c.Server, Tool: c.Tool, Args: args}
	return args != "" && c.Grade == identity.GradeVerified && slices.ContainsFunc(s.Approvals, func(a ActiveApproval) bool {
		return a.Approval == asked && now.Before(a.Expires)
	})
}

// Reviewed applies a model's verdict to a decision of the rules. It only
// narrows: whatever the verdict, a call the rules deny stays denied (R-3).
func Reviewed(d Decision, verdict, onFailure string) Decision {
	if d.Effect != Allow || d.Reason != ReasonAllowed || !d.Enforced {
		return d
	}
	switch {
	case verdict == VerdictPass, verdict == VerdictFailed && onFailure == ReviewFailurePass:
		return d
	case verdict == VerdictDeny:
		d.Reason = ReasonModelDenied
	case verdict == VerdictAsk:
		d.Reason = ReasonNeedsPerson
	default:
		d.Reason = ReasonNoModel
	}
	d.Effect, d.Rule = Deny, ""
	return d
}

// Weigh turns a decision model's probabilities into a verdict
// (spec/checker.md). Numbers that are no probabilities of three answers
// give VerdictFailed, never a pass.
func Weigh(pass, deny, ask, passAt float64) string {
	for _, p := range []float64{pass, deny, ask} {
		if !(p >= 0 && p <= 1) {
			return VerdictFailed
		}
	}
	if math.Abs(pass+deny+ask-1) > rounding {
		return VerdictFailed
	}
	switch {
	case pass >= passAt:
		return VerdictPass
	case ask > deny:
		return VerdictAsk
	default:
		return VerdictDeny
	}
}

// rounding allows for probabilities the provider rounded.
const rounding = 0.05
