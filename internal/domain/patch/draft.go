package patch

import (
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
