package adapt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/app/lookup"
	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/policy"
)

// Case is an example call and what the written policy says of it.
type Case struct {
	Agent  string          `json:"agent"`
	Person string          `json:"person"`
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
	Expect string          `json:"expect"`
	Why    string          `json:"why"`
}

// Outcome is what the drafted rules do with a case.
type Outcome struct {
	Case
	Decided string   `json:"decided"`
	Reason  string   `json:"reason"`
	Objects []string `json:"objects,omitempty"`
}

type written struct {
	Rules []policy.Rule `json:"rules"`
	Open  []string      `json:"open"`
	// Wrong are cases whose expectation the policy does not support.
	Wrong []int `json:"wrong_cases"`
}

// allRules drafts for each agent by itself, all at the same time.
func (a *Agent) allRules(ctx context.Context, in Input, s survey, d Draft) (Draft, error) {
	drafts, cases, errs := make([]Draft, len(s.Agents)), make([][]Case, len(s.Agents)), make([]error, len(s.Agents))
	each(len(s.Agents), func(i int) { cases[i], errs[i] = a.cases(ctx, in, s, s.Agents[i]) })
	if err := a.reread(ctx, in, s, slices.Concat(cases...), &d); err != nil {
		return d, err
	}
	each(len(s.Agents), func(i int) {
		if errs[i] == nil {
			drafts[i], errs[i] = a.rules(ctx, in, s, s.Agents[i], d.Profile, cases[i])
		}
	})
	for i, one := range drafts {
		if errors.Is(errs[i], ErrModel) {
			d.Doubts = append(d.Doubts, s.Agents[i]+": the model gave no usable rules, so this agent has none")
			errs[i] = nil
		}
		d.Rules, d.Open, d.Failed = append(d.Rules, one.Rules...), append(d.Open, one.Open...), append(d.Failed, one.Failed...)
		d.Passed += one.Passed
	}
	if err := errors.Join(errs...); err != nil {
		return d, err
	}
	if len(d.Rules) == 0 {
		return d, fmt.Errorf("%w: %s", ErrModel, strings.Join(d.Doubts, "; "))
	}
	return d, nil
}

func (a *Agent) rules(ctx context.Context, in Input, s survey, agent string, profile catalog.Profile, cases []Case) (Draft, error) {
	var best Draft
	drafted := false
	turns := []string{encode(map[string]any{"agent": agent, "policy": in.Policy, "scheme": s.Scheme, "facts": s.Facts, "operations": nameable(profile), "recently_refused": in.Refused})}
	for round := range 2 * corrections {
		var w written
		text, err := a.ask(ctx, rulesSystem, turns, &w)
		if errors.Is(err, ErrModel) && drafted {
			return best, nil
		}
		if err != nil {
			return best, err
		}
		problems := checkRules(w.Rules, agent, profile)
		if len(problems) > 0 {
			if round == 2*corrections-1 && !drafted {
				return best, fmt.Errorf("%w: %s", ErrModel, strings.Join(problems, "; "))
			}
			turns = append(turns[:1], text, "Correct this and reply with all rules again:\n"+strings.Join(problems, "\n"))
			continue
		}
		for i := range w.Rules {
			w.Rules[i].Server = in.Name
		}
		cases = without(cases, w.Wrong)
		d := Draft{Rules: w.Rules, Open: w.Open}
		for i, o := range a.outcomes(ctx, in.Name, profile, w.Rules, cases) {
			if o.Decided == o.Expect {
				d.Passed++
			} else {
				o.Why = fmt.Sprintf("case %d: %s", i, o.Why)
				d.Failed = append(d.Failed, o)
			}
		}
		a.say("%s: %d of %d example calls decided as the policy says", agent, d.Passed, len(cases))
		if !drafted || better(d, best) {
			best, drafted = d, true
		}
		if len(d.Failed) == 0 {
			break
		}
		turns = append(turns[:1], text, disagreement+encode(d.Failed))
	}
	return best, nil
}

// better prefers the rules that wrongly open less, then those that
// agree with it more often.
func better(d, than Draft) bool {
	opened := func(d Draft) (n int) {
		for _, o := range d.Failed {
			if o.Decided == "allow" {
				n++
			}
		}
		return n
	}
	if a, b := opened(d), opened(than); a != b {
		return a < b
	}
	return len(d.Failed) < len(than.Failed)
}

const disagreement = `Someone who saw only the policy wrote example calls. The rules decide these differently from what they expect. For each, read the policy again. Where the rules are wrong, correct them. Where the case is wrong or the policy does not settle it, put its number in "wrong_cases". Never open more than the policy grants only to satisfy a case; a call refused as "object_invalid" or "call_not_read" cannot be opened by a rule. Reply with all rules again: {"rules": [...], "open": [...], "wrong_cases": [numbers]}
`

func without(cases []Case, wrong []int) []Case {
	var left []Case
	for i, c := range cases {
		if !slices.Contains(wrong, i) {
			left = append(left, c)
		}
	}
	return left
}

func (a *Agent) cases(ctx context.Context, in Input, s survey, agent string) ([]Case, error) {
	short := make([]map[string]any, 0, len(in.Tools))
	for _, t := range in.Tools {
		short = append(short, map[string]any{"tool": t.Name, "says": clip(stringOf(t.Raw.Get("description")), 200), "arguments": argumentsOf(t), "required": requiredOf(t)})
	}
	var out struct {
		Cases []Case `json:"cases"`
	}
	if _, err := a.ask(ctx, casesSystem, []string{encode(map[string]any{"agent": agent, "policy": in.Policy, "names": s.Facts, "tools": short})}, &out); err != nil {
		return nil, err
	}
	var usable []Case
	for _, c := range out.Cases {
		known := slices.ContainsFunc(in.Tools, func(t catalog.Described) bool { return t.Name == c.Tool })
		if _, err := canonical.Parse(c.Args); err == nil && known && (c.Expect == policy.Allow || c.Expect == policy.Deny) {
			usable = append(usable, c)
		}
	}
	return usable, nil
}

type nameableOp struct {
	Op      string     `json:"op"`
	Tier    string     `json:"tier"`
	Objects [][]string `json:"objects,omitempty"`
	Read    any        `json:"read_from,omitempty"`
	Note    string     `json:"note,omitempty"`
}

// nameable lists the operations as rules name them, with the forms their
// objects take.
func nameable(p catalog.Profile) []nameableOp {
	var out []nameableOp
	for _, op := range p.Operations {
		if len(op.Variants) == 0 {
			out = append(out, nameableOp{op.Op, op.Tier, op.Shapes(""), op.ObjectArgs, op.Note})
			continue
		}
		for _, v := range slices.Sorted(maps.Keys(op.Variants)) {
			from := op.ObjectArgs
			if own, ok := op.VariantObjects[v]; ok {
				from = own
			}
			out = append(out, nameableOp{op.Op + catalog.VariantSign + v, op.Variants[v], op.Shapes(v), from, op.Note})
		}
	}
	return out
}

func checkRules(rules []policy.Rule, agent string, p catalog.Profile) []string {
	var problems []string
	known := map[string][][]string{}
	texts := map[string]bool{}
	for _, op := range p.Operations {
		for _, n := range append(slices.Sorted(maps.Keys(op.Variants)), "") {
			name := op.Op
			if n != "" {
				name += catalog.VariantSign + n
			}
			known[name], texts[name] = op.Shapes(n), op.Text != nil
		}
	}
	for i, r := range rules {
		at := fmt.Sprintf("rule %d (%s): ", i, r.Agent)
		if r.Agent != agent || len(r.Ops) == 0 || (r.Effect != policy.Allow && r.Effect != policy.Deny) {
			problems = append(problems, at+"agent "+agent+", ops and effect allow or deny are required")
		}
		if r.Effect == policy.Allow && slices.Contains(r.Ops, policy.Any) {
			problems = append(problems, at+"an allow names its operations")
		}
		for _, op := range r.Ops {
			if op == policy.Any {
				continue
			}
			shapes, ok := known[op]
			tool, _, variant := strings.Cut(op, catalog.VariantSign)
			whole := !variant && slices.ContainsFunc(p.Operations, func(o catalog.ProfileOp) bool { return o.Op == tool && len(o.Variants) > 0 })
			switch {
			case !ok:
				problems = append(problems, at+op+" is no operation of the list")
			case whole && r.Effect == policy.Allow:
				problems = append(problems, at+op+" has variants: name the ones to open")
			case texts[op]:
			case len(shapes) == 0 && len(r.Objects) > 0 && r.Effect == policy.Allow:
				problems = append(problems, at+op+" has no object, so a rule with objects never matches it: use a rule of its own, without objects, if the policy grants it")
			case len(shapes) > 0 && len(r.Objects) == 0 && r.Effect == policy.Allow:
				problems = append(problems, at+op+" acts on objects: name them")
			case len(shapes) > 0 && len(r.Objects) > 0 && !slices.ContainsFunc(r.Objects, func(o string) bool {
				return slices.ContainsFunc(shapes, func(s []string) bool { return catalog.Fits(o, s) })
			}):
				problems = append(problems, fmt.Sprintf("%s%s has objects of the form %v, which none of %v can match", at, op, shapes, r.Objects))
			}
		}
	}
	return problems
}

var errNoServer = errors.New("adapt: may not ask the server")

// outcomes decides the cases as the gateway would with these rules.
func (a *Agent) outcomes(ctx context.Context, server string, p catalog.Profile, rules []policy.Rule, cases []Case) []Outcome {
	s := policy.Genesis()
	s.Modes[server] = policy.Enforce
	for i, r := range rules {
		s.Rules = append(s.Rules, policy.Active{ID: fmt.Sprint(i), Rule: r})
	}
	ops := map[string]catalog.Confirmation{}
	for _, op := range p.Operations {
		ops[op.Op] = catalog.Confirmation{Server: server, Op: op.Op, Tier: op.Tier, ObjectArg: op.ObjectArg, Reading: op.Reading}
	}
	find := func(l catalog.Lookup, value string) (string, bool, error) {
		if a.Server == nil {
			return "", false, errNoServer
		}
		return lookup.Find(ctx, asking{a.Server}, server, l, value)
	}
	var out []Outcome
	for _, c := range cases {
		o := Outcome{Case: c}
		call := policy.Call{Agent: c.Agent, Person: c.Person, Grade: identity.GradeVerified, Server: server, Readable: true, ArgsExact: true}
		call.Target = catalog.Target{Op: c.Tool, Tool: c.Tool, Tier: catalog.Unconfirmed}
		if conf, ok := ops[c.Tool]; ok {
			args, _ := canonical.Parse(c.Args)
			call.Tier = conf.Tier
			targets, invalid := conf.Read(args, catalog.Sources{Texts: a.Texts, Find: find})
			if call.Invalid = invalid; invalid == "" {
				call.Target, call.Also = targets[0], targets[1:]
			}
		}
		for _, t := range append([]catalog.Target{call.Target}, call.Also...) {
			o.Objects = append(o.Objects, t.Op+" on "+t.Object)
		}
		d := policy.Decide(call, s, time.Time{})
		o.Decided, o.Reason = d.Effect, d.Reason
		out = append(out, o)
	}
	return out
}

type asking struct{ s Server }

func (q asking) Ask(ctx context.Context, _, tool string, args map[string]string) ([]byte, string, error) {
	return q.s.Text(ctx, tool, args)
}
