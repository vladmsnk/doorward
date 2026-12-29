package patch

import (
	"cmp"
	"maps"
	"slices"
	"sort"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Baseline drafts a widen patch that grants each agent, on one server,
// what it was recorded using: read and write operations only, with the
// objects seen where the operation has an object argument. Critical and
// unconfirmed operations are left out even when they were called; a
// person adds them by name if they are meant.
func Baseline(server string, recs []record.Decision, tier func(op string) (string, bool), issued time.Time) (Patch, []string) {
	type key struct{ agent, op string }
	objects := map[key]map[string]bool{}
	var leftOut []string
	for _, d := range recs {
		if d.Server != server || !d.Readable || d.Tier == catalog.Protocol || d.Actor.Agent == "" || !d.Authenticated() {
			continue
		}
		t, hasObject := tier(d.Op)
		if t != catalog.Read && t != catalog.Write {
			if !slices.Contains(leftOut, d.Op) {
				leftOut = append(leftOut, d.Op)
			}
			continue
		}
		if hasObject && d.Object == "" {
			// A grant without objects would open every object; a person
			// adds one by name if a call without an object is meant.
			note := d.Op + " (call without an object)"
			if !slices.Contains(leftOut, note) {
				leftOut = append(leftOut, note)
			}
			continue
		}
		k := key{d.Actor.Agent, d.Op}
		if objects[k] == nil {
			objects[k] = map[string]bool{}
		}
		if hasObject {
			objects[k][d.Object] = true
		}
	}
	byAgent := map[string][]string{}
	var rules []policy.Rule
	for k, objs := range objects {
		if len(objs) == 0 {
			byAgent[k.agent] = append(byAgent[k.agent], k.op)
			continue
		}
		rules = append(rules, policy.Rule{Agent: k.agent, Server: server, Ops: []string{k.op}, Objects: sortedKeys(objs), Effect: policy.Allow})
	}
	for agent, ops := range byAgent {
		sort.Strings(ops)
		rules = append(rules, policy.Rule{Agent: agent, Server: server, Ops: ops, Effect: policy.Allow})
	}
	slices.SortFunc(rules, func(a, b policy.Rule) int {
		if a.Agent != b.Agent {
			return compare(a.Agent, b.Agent)
		}
		return compare(a.Ops[0], b.Ops[0])
	})
	sort.Strings(leftOut)
	return Patch{Type: Type, Class: Widen, Issued: issued.UTC().Format(time.RFC3339), Rules: rules,
		Note: "Baseline drafted from recorded use; review before signing"}, leftOut
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func compare(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Withdraw drafts a narrow patch that denies an agent everything on each
// server, open streams included. It does not expire.
func Withdraw(agent string, servers []string, issued time.Time) Patch {
	p := Patch{Type: Type, Class: Narrow, Issued: issued.UTC().Format(time.RFC3339), Note: "Withdraws all access of " + agent}
	for _, s := range servers {
		p.Rules = append(p.Rules, policy.Rule{Agent: agent, Server: s, Ops: []string{policy.Any}, Effect: policy.Deny})
	}
	return p
}

// Grant drafts a widen patch that allows an agent operations on a server,
// only on objects when there are any. A zero expires means never.
func Grant(agent, server string, ops, objects []string, issued, expires time.Time) Patch {
	p := Patch{Type: Type, Class: Widen, Issued: issued.UTC().Format(time.RFC3339),
		Rules: []policy.Rule{{Agent: agent, Server: server, Ops: ops, Objects: objects, Effect: policy.Allow}}}
	if !expires.IsZero() {
		p.Expires = expires.UTC().Format(time.RFC3339)
	}
	return p
}

// EnforceMode drafts the settings patch that has a server enforce.
func EnforceMode(server string, issued time.Time) Patch {
	return Patch{Type: Type, Class: Settings, Issued: issued.UTC().Format(time.RFC3339), Modes: []Mode{{Server: server, Mode: policy.Enforce}},
		Note: "From now on calls without a grant are refused on " + server}
}

// Refusal is a kind of recorded call that enforce mode would refuse.
type Refusal struct {
	Agent, Op, Object, Reason string
	Calls                     int
	Last                      string
}

// ReasonObjectUnknown is the reason of a recorded call whose object was
// not known yet: nobody can say whether a grant covers it.
const ReasonObjectUnknown = "object_unknown"

// Refusals decides a server's recorded calls again, as if it enforced the
// rule set s at now. It returns how many calls it decided and those it
// would refuse, the most frequent first.
func Refusals(s *policy.State, server string, recs []record.Decision, tier func(op string) (string, bool), now time.Time) (int, []Refusal) {
	enforcing := *s
	enforcing.Modes = maps.Clone(s.Modes)
	if enforcing.Modes == nil {
		enforcing.Modes = map[string]string{}
	}
	enforcing.Modes[server] = policy.Enforce
	type key struct{ agent, op, object, reason string }
	found := map[key]*Refusal{}
	calls := 0
	for _, d := range recs {
		if d.Server != server || !d.Authenticated() || d.Tier == catalog.Protocol {
			continue
		}
		calls++
		c := policy.Call{Agent: d.Actor.Agent, Grade: d.Actor.Grade, Server: server, Op: d.Op, Object: d.Object, HasObject: d.Object != "",
			Readable: d.Readable, ArgsExact: d.Args == nil || d.Args.Withheld == ""}
		var hasObject bool
		c.Tier, hasObject = tier(d.Op)
		got := policy.Decide(c, &enforcing, now)
		if got.Effect != policy.Deny {
			continue
		}
		if hasObject && d.Object == "" && got.Reason == policy.ReasonNotAllowed {
			got.Reason = ReasonObjectUnknown
		}
		k := key{d.Actor.Agent, d.Op, d.Object, got.Reason}
		if found[k] == nil {
			found[k] = &Refusal{Agent: k.agent, Op: k.op, Object: k.object, Reason: k.reason}
		}
		found[k].Calls++
		found[k].Last = max(found[k].Last, d.TS)
	}
	var out []Refusal
	for _, r := range found {
		out = append(out, *r)
	}
	slices.SortFunc(out, func(a, b Refusal) int {
		return cmp.Or(b.Calls-a.Calls, cmp.Compare(a.Agent, b.Agent), cmp.Compare(a.Op, b.Op), cmp.Compare(a.Object, b.Object), cmp.Compare(a.Reason, b.Reason))
	})
	return calls, out
}
