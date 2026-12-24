// Package policy holds rules and decides calls (spec/rules.md). Decide
// is pure: the call, the rule set and the time are its only inputs, so
// no model output can reach a decision (R-3, R-4).
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/message"
)

const (
	Allow = "allow"
	Deny  = "deny"
	Watch = "watch"

	Observe = "observe"
	Enforce = "enforce"

	ReasonAllowed     = "allowed"
	ReasonProtocol    = "protocol"
	ReasonNotAllowed  = "not_allowed"
	ReasonDenied      = "denied_by_rule"
	ReasonNotVerified = "identity_not_verified"
	ReasonUnreadable  = "unreadable"
	ReasonArgsInexact = "args_not_exact"
	ReasonObjectBad   = "object_invalid"

	Any = "*"
)

type Rule struct {
	Agent   string   `json:"agent"`
	Server  string   `json:"server"`
	Ops     []string `json:"ops"`
	Objects []string `json:"objects,omitempty"`
	Effect  string   `json:"effect"`
}

// Active is a rule of an accepted patch, with the patch's expiry.
type Active struct {
	ID      string
	Patch   string
	Rule    Rule
	Expires time.Time
}

// State is the rule set at one version.
type State struct {
	Version       string
	Rules         []Active
	Modes         map[string]string
	Confirmations map[string]catalog.Confirmation
}

// Genesis is the rule set before any patch: no rules, every server
// observed, nothing confirmed.
func Genesis() *State {
	sum := sha256.Sum256([]byte("doorward rules v1"))
	return &State{Version: hex.EncodeToString(sum[:]), Modes: map[string]string{}, Confirmations: map[string]catalog.Confirmation{}}
}

func confKey(server, op string) string { return server + "\x00" + op }

func (s *State) Mode(server string) string {
	if m := s.Modes[server]; m == Enforce {
		return Enforce
	}
	return Observe
}

func (s *State) Confirmation(server, op string) *catalog.Confirmation {
	c, ok := s.Confirmations[confKey(server, op)]
	if !ok {
		return nil
	}
	return &c
}

type Call struct {
	Agent     string
	Grade     string
	Server    string
	Op        string
	Object    string
	HasObject bool
	Tier      string
	Readable  bool
	ArgsExact bool
	// ObjectInvalid: the object argument is not a string, or only a case
	// variant of its name is present, which a folding upstream would read.
	ObjectInvalid bool
}

type Decision struct {
	Effect   string
	Rule     string
	Reason   string
	Enforced bool
	Watch    []string
}

func (r Rule) matches(c Call) bool {
	if (r.Agent != Any && r.Agent != c.Agent) || r.Server != c.Server {
		return false
	}
	if !slices.Contains(r.Ops, Any) && !slices.Contains(r.Ops, c.Op) {
		return false
	}
	return len(r.Objects) == 0 || (c.HasObject && slices.Contains(r.Objects, c.Object))
}

func (a Active) live(now time.Time) bool { return a.Expires.IsZero() || now.Before(a.Expires) }

// Change is a new rule set and the accepted patch that produced it.
type Change struct {
	State *State
	Patch string
	At    time.Time
}

// Withdrawn decides a running call again, as spec/rules.md "Decide again"
// says, and reports whether enforce mode must stop it. An allow rule
// counts if it was live when the call started, a deny rule if it is live
// now, so time passing never withdraws anything (W-2).
func Withdrawn(c Call, s *State, started, now time.Time) (Decision, bool) {
	d := decideIn(c, s, started, now)
	return d, d.Enforced && d.Effect == Deny
}

// Decide follows the steps of spec/rules.md in order.
func Decide(c Call, s *State, now time.Time) Decision {
	d := decideIn(c, s, now, now)
	for _, a := range s.Rules {
		if a.Rule.Effect == Watch && a.live(now) && a.Rule.matches(c) {
			d.Watch = append(d.Watch, a.ID)
		}
	}
	return d
}

// endsStreams: a deny of everything on a server also denies the streams
// on which it goes on sending what the agent may no longer read. Other
// protocol calls carry no data of a tool and stay allowed.
func (r Rule) endsStreams(c Call) bool {
	return (c.Op == message.OpStream || c.Op == message.OpListen) &&
		r.Effect == Deny && slices.Contains(r.Ops, Any) && len(r.Objects) == 0 && r.matches(c)
}

func decideIn(c Call, s *State, allowsAt, deniesAt time.Time) Decision {
	d := decide(c, s, allowsAt, deniesAt)
	d.Enforced = s.Mode(c.Server) == Enforce
	if d.Enforced && d.Effect == Allow && d.Reason == ReasonAllowed && c.Grade != identity.GradeVerified {
		d.Effect, d.Rule, d.Reason = Deny, "", ReasonNotVerified
	}
	return d
}

func decide(c Call, s *State, allowsAt, deniesAt time.Time) Decision {
	switch {
	case !c.Readable:
		return Decision{Effect: Deny, Reason: ReasonUnreadable}
	case c.Tier == catalog.Protocol:
		for _, a := range s.Rules {
			if a.live(deniesAt) && a.Rule.endsStreams(c) {
				return Decision{Effect: Deny, Rule: a.ID, Reason: ReasonDenied}
			}
		}
		return Decision{Effect: Allow, Reason: ReasonProtocol}
	case !c.ArgsExact:
		return Decision{Effect: Deny, Reason: ReasonArgsInexact}
	case c.ObjectInvalid:
		return Decision{Effect: Deny, Reason: ReasonObjectBad}
	}
	for _, a := range s.Rules {
		if a.Rule.Effect == Deny && a.live(deniesAt) && a.Rule.matches(c) {
			return Decision{Effect: Deny, Rule: a.ID, Reason: ReasonDenied}
		}
	}
	risky := c.Tier == catalog.Critical || c.Tier == catalog.Unconfirmed || c.Tier == ""
	for _, a := range s.Rules {
		if a.Rule.Effect != Allow || !a.live(allowsAt) || !a.Rule.matches(c) {
			continue
		}
		if risky && !slices.Contains(a.Rule.Ops, c.Op) {
			continue
		}
		return Decision{Effect: Allow, Rule: a.ID, Reason: ReasonAllowed}
	}
	return Decision{Effect: Deny, Reason: ReasonNotAllowed}
}
