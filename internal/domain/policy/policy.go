// Package policy holds rules and decides calls (spec/rules.md). Decide
// is pure: the call, the rule set and the time are its only inputs, so
// no model output can reach a decision (R-3, R-4).
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/record"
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
	ReasonObjectBad   = catalog.ObjectInvalid
	ReasonNotRead     = catalog.NotRead

	Any = "*"
	// Nobody, among the people of a rule, is an agent acting on its own.
	Nobody = "-"
)

type Rule struct {
	Agent   string   `json:"agent"`
	Server  string   `json:"server"`
	Ops     []string `json:"ops"`
	Objects []string `json:"objects,omitempty"`
	Except  []string `json:"except,omitempty"`
	People  []string `json:"people,omitempty"`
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
	Approvals     []ActiveApproval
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

// described finds the confirmation of a name that may carry a variant, as
// "issue_write:create" does.
func (s *State) described(server, op string) (c *catalog.Confirmation, tool, variant string) {
	if c := s.Confirmation(server, op); c != nil {
		return c, op, ""
	}
	if i := strings.LastIndex(op, catalog.VariantSign); i > 0 {
		if c := s.Confirmation(server, op[:i]); c != nil && len(c.Variants) > 0 {
			return c, op[:i], op[i+1:]
		}
	}
	return nil, op, ""
}

// Operation is what the rule set knows of an operation as rules and
// records name it.
type Operation struct {
	Tool, Tier       string
	HasObject, Built bool
	// Whole is a name without the variant that its confirmation asks for:
	// no call has it, and no allow rule opens it.
	Whole bool
}

func (s *State) Operation(server, op string, observed func(server, tool string) *record.Tool) Operation {
	c, tool, variant := s.described(server, op)
	c = catalog.InForce(observed(server, tool), c)
	return Operation{Tool: tool, Tier: c.TierOf(variant), HasObject: c.HasObject(), Built: c.BuildsObject(),
		Whole: c != nil && len(c.Variants) > 0 && variant == ""}
}

type Call struct {
	Agent string
	// Person is whom the agent acts for; empty when it acts on its own.
	Person    string
	Grade     string
	Server    string
	Readable  bool
	ArgsExact bool
	// Invalid is the reason why the call's arguments could not be read as
	// its confirmation says; empty when they could.
	Invalid string
	catalog.Target
	// Also is what the call does besides Target.
	Also []catalog.Target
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
	if !slices.Contains(r.Ops, Any) && !slices.Contains(r.Ops, c.Op) && (r.Effect == Allow || c.Tool == "" || !slices.Contains(r.Ops, c.Tool)) {
		return false
	}
	return r.matchesPerson(c.Person) && r.matchesObject(c)
}

func (r Rule) matchesPerson(person string) bool {
	if len(r.People) == 0 {
		return true
	}
	return slices.ContainsFunc(r.People, func(p string) bool {
		if p == Nobody || person == "" {
			return p == Nobody && person == ""
		}
		return p == person || (r.Effect != Allow && strings.EqualFold(p, person))
	})
}

func (r Rule) matchesObject(c Call) bool {
	if len(r.Except) > 0 && (!c.HasObject || within(r.Except, c.Object)) {
		return false
	}
	if len(r.Objects) == 0 {
		return true
	}
	return c.HasObject && slices.ContainsFunc(r.Objects, func(o string) bool {
		switch {
		case o == c.Object:
			return true
		case r.Effect != Allow && !c.Built:
			return strings.EqualFold(o, c.Object)
		case r.Effect != Allow:
			return within([]string{o}, c.Object)
		}
		return c.Built && opens(strings.Split(o, catalog.Separator), strings.Split(c.Object, catalog.Separator))
	})
}

func within(patterns []string, object string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		return closes(strings.Split(p, catalog.Separator), strings.Split(object, catalog.Separator))
	})
}

// opens matches an allow's object: "*" is one segment, or one and more at
// the end, and never a part the call did not state.
func opens(pattern, object []string) bool {
	last := len(pattern) - 1
	if len(object) <= last || (len(object) > len(pattern) && pattern[last] != Any) {
		return false
	}
	for i, segment := range object {
		p := pattern[min(i, last)]
		if p != segment && (p != Any || segment == catalog.Unsaid) {
			return false
		}
	}
	return true
}

// closes matches a deny's object, wider than opens: in any letter case, as
// many servers ignore it, and with everything beneath it.
func closes(pattern, object []string) bool {
	if len(object) < len(pattern) {
		return false
	}
	for i, p := range pattern {
		if p != Any && !strings.EqualFold(p, object[i]) {
			return false
		}
	}
	return true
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
		if a.Rule.Effect == Watch && a.live(now) && slices.ContainsFunc(c.each(), a.Rule.matches) {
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
	d := decideAll(c, s, allowsAt, deniesAt)
	d.Enforced = s.Mode(c.Server) == Enforce
	if d.Enforced && d.Effect == Allow && d.Reason == ReasonAllowed && c.Grade != identity.GradeVerified {
		d.Effect, d.Rule, d.Reason = Deny, "", ReasonNotVerified
	}
	return d
}

// each gives one call for each thing c does.
func (c Call) each() []Call {
	calls := []Call{c}
	for _, t := range c.Also {
		one := c
		one.Target = t
		calls = append(calls, one)
	}
	return calls
}

// decideAll allows a call only if everything it does is allowed. A rule
// that denies a part of it is named before a part no rule allows.
func decideAll(c Call, s *State, allowsAt, deniesAt time.Time) Decision {
	var first Decision
	for i, one := range c.each() {
		d := decide(one, s, allowsAt, deniesAt)
		if d.Reason == ReasonDenied {
			return d
		}
		if i == 0 || (d.Effect == Deny && first.Effect == Allow) {
			first = d
		}
	}
	return first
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
	case c.Invalid != "":
		return Decision{Effect: Deny, Reason: c.Invalid}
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
