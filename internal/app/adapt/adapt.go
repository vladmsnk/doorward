// Package adapt has a model draft how a new server's calls are read and
// the rules for them, from the tools the server lists and a policy in
// plain words (spec/adapt.md). Every draft is checked by a program and
// tried on example calls. It signs nothing: a person does.
package adapt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/policy"
)

// Model answers the last of the turns, which are its own and the
// program's in alternation, the program's first.
type Model interface {
	Answer(ctx context.Context, system string, turns []string) (string, error)
}

// Server calls tools of the server itself. The agent uses it only for
// tools the server calls read-only.
type Server interface {
	Text(ctx context.Context, tool string, args any) (answer []byte, refused string, err error)
}

type Agent struct {
	Model Model
	// Server is nil when the model may not look around: the model's
	// provider would see what the server answers.
	Server Server
	Texts  map[string]catalog.TextReader
	Say    func(string)
	mu     sync.Mutex
}

type Input struct {
	Name   string
	Tools  []catalog.Described
	Policy string
	// Known is a reviewed profile: its operations are kept as they are.
	Known catalog.Profile
	// Refused are recorded calls the rules turned away, one a line.
	Refused []string
}

type Draft struct {
	Profile catalog.Profile
	Scheme  string
	Rules   []policy.Rule
	// Open are the model's questions, Doubts the program's, Failed the
	// cases on which rules and policy still disagree.
	Open, Doubts []string
	Failed       []Outcome
	Passed       int
}

const (
	batch       = 5
	atOnce      = 6
	corrections = 3
	looks       = 4
)

var ErrModel = errors.New("adapt: the model gave no usable draft")

func (a *Agent) Draft(ctx context.Context, in Input) (Draft, error) {
	var d Draft
	tools := map[string]catalog.Described{}
	for _, t := range in.Tools {
		tools[t.Name] = t
	}
	d.Profile = catalog.Profile{Profile: in.Name, Source: "Drafted by a model from the server's own tool list and the written policy", Roles: in.Known.Roles}
	for _, op := range in.Known.Operations {
		if _, there := tools[op.Op]; there {
			d.Profile.Operations = append(d.Profile.Operations, op)
		}
	}
	survey, err := a.survey(ctx, in, tools)
	if err != nil {
		return d, err
	}
	d.Scheme = survey.Scheme
	var left []catalog.Described
	for _, t := range in.Tools {
		if !slices.ContainsFunc(d.Profile.Operations, func(op catalog.ProfileOp) bool { return op.Op == t.Name }) {
			left = append(left, t)
		}
	}
	if err := a.describeAll(ctx, survey, left, tools, &d); err != nil {
		return d, err
	}
	return a.allRules(ctx, in, survey, d)
}

func (a *Agent) say(format string, args ...any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.Say != nil {
		a.Say(fmt.Sprintf(format, args...))
	}
}

type survey struct {
	Scheme  string                    `json:"scheme"`
	Lookups map[string]catalog.Lookup `json:"lookups"`
	Facts   any                       `json:"facts"`
	Agents  []string                  `json:"agents"`
	Try     []struct {
		Tool string         `json:"tool"`
		Args map[string]any `json:"args"`
	} `json:"try"`
}

func (a *Agent) survey(ctx context.Context, in Input, tools map[string]catalog.Described) (survey, error) {
	short := make([]map[string]any, 0, len(in.Tools))
	for _, t := range in.Tools {
		short = append(short, map[string]any{"tool": t.Name, "says": clip(stringOf(t.Raw.Get("description")), 160), "read_only": t.ReadOnly, "arguments": argumentsOf(t)})
	}
	turns := []string{encode(map[string]any{"policy": in.Policy, "you_may_try": a.Server != nil, "tools": short})}
	tried, wrong := 0, 0
	for {
		var s survey
		text, err := a.ask(ctx, surveySystem, turns, &s)
		if err != nil {
			return s, err
		}
		var reply string
		switch {
		case len(s.Try) > 0 && a.Server != nil && tried < looks:
			tried++
			reply = a.try(ctx, s, tools)
		case len(s.Try) > 0:
			reply = "No more tries. Reply with scheme, lookups and facts."
		default:
			problems := a.checkLookups(ctx, s, tools)
			if s.Scheme == "" {
				problems = append(problems, "scheme is missing")
			}
			for _, agent := range s.Agents {
				if agent == "" || !strings.Contains(in.Policy, agent) {
					problems = append(problems, fmt.Sprintf("the policy names no agent %q", agent))
				}
			}
			if len(s.Agents) == 0 {
				problems = append(problems, "agents is missing: every agent the policy names")
			}
			if len(problems) == 0 {
				a.say("objects are named: %s", s.Scheme)
				return s, nil
			}
			reply = "Correct this and reply with the whole JSON again:\n" + strings.Join(problems, "\n")
		}
		if len(s.Try) == 0 || tried >= looks {
			if wrong++; wrong > corrections+1 {
				return s, fmt.Errorf("%w: %s", ErrModel, reply)
			}
		}
		turns = append(turns, text, reply)
	}
}

func (a *Agent) try(ctx context.Context, s survey, tools map[string]catalog.Described) string {
	var out []map[string]any
	for _, t := range s.Try[:min(len(s.Try), 6)] {
		one := map[string]any{"tool": t.Tool, "args": t.Args}
		if !tools[t.Tool].ReadOnly {
			one["refused"] = "only tools the server calls read-only can be tried"
		} else if answer, refused, err := a.Server.Text(ctx, t.Tool, t.Args); err != nil {
			one["error"] = clip(err.Error(), 300)
		} else if refused != "" {
			one["error"] = clip(refused, 300)
		} else {
			one["answer"] = outline(answer)
		}
		a.say("looked with %s", t.Tool)
		out = append(out, one)
	}
	return encode(map[string]any{"answers": out})
}

// checkLookups holds lookups against the schemas and, when it may, tries
// each with a name that cannot exist to see what the server says then.
func (a *Agent) checkLookups(ctx context.Context, s survey, tools map[string]catalog.Described) []string {
	var problems []string
	for name, l := range s.Lookups {
		probe := catalog.ProfileOp{Op: name, Tier: catalog.Read, Reading: catalog.Reading{ObjectArgs: []string{"@" + name + ":x"}, Lookups: map[string]catalog.Lookup{name: l}}}
		stand := catalog.Described{}
		stand.Name, stand.ReadOnly = name, true
		with := map[string]catalog.Described{name: stand}
		for n, t := range tools {
			with[n] = t
		}
		found := probe.Compare(with)
		problems = append(problems, found.Errors...)
		if a.Server == nil || len(found.Errors) > 0 {
			continue
		}
		args := map[string]any{l.Arg: "doorward-none"}
		for k, v := range l.With {
			args[k] = v
		}
		if _, refused, err := a.Server.Text(ctx, l.Tool, args); err == nil && refused != "" && (l.Absent == "" || !strings.Contains(refused, l.Absent)) {
			problems = append(problems, fmt.Sprintf("lookup %s: absent must be a piece of what the server says of a thing that does not exist: %q", name, clip(refused, 400)))
		}
	}
	return problems
}

// describeAll puts the tools to the model in small lists at the same time.
func (a *Agent) describeAll(ctx context.Context, s survey, left []catalog.Described, tools map[string]catalog.Described, d *Draft) error {
	lists := slices.Collect(slices.Chunk(left, batch))
	ops, doubts, errs := make([][]catalog.ProfileOp, len(lists)), make([][]string, len(lists)), make([]error, len(lists))
	each(len(lists), func(i int) { ops[i], doubts[i], errs[i] = a.describe(ctx, s, lists[i], tools) })
	drafted := slices.Concat(ops...)
	d.Doubts = append(d.Doubts, slices.Concat(doubts...)...)
	all := catalog.Profile{Operations: slices.Concat(d.Profile.Operations, drafted)}
	for i, op := range drafted {
		var added [][]string
		if drafted[i], added = all.Place(op.OnlyNamed()); len(added) > 0 {
			d.Doubts = append(d.Doubts, fmt.Sprintf("%s took the container from the call alone; the program added %v, so the place a thing lies in counts too", op.Op, added))
		}
	}
	d.Profile.Operations = append(d.Profile.Operations, drafted...)
	a.say("%d of %d tools described", len(d.Profile.Operations), len(tools))
	if len(d.Profile.Operations) == 0 {
		return errors.Join(append(errs, ErrModel)...)
	}
	return errors.Join(errs...)
}

// each runs n questions, a few at the same time.
func each(n int, do func(i int)) {
	var wg sync.WaitGroup
	free := make(chan struct{}, atOnce)
	for i := range n {
		wg.Go(func() {
			free <- struct{}{}
			defer func() { <-free }()
			do(i)
		})
	}
	wg.Wait()
}

func (a *Agent) describe(ctx context.Context, s survey, some []catalog.Described, tools map[string]catalog.Described) ([]catalog.ProfileOp, []string, error) {
	full := make([]json.RawMessage, 0, len(some))
	for _, t := range some {
		full = append(full, schemaText(t))
	}
	turns := []string{encode(map[string]any{"scheme": s.Scheme, "lookups": s.Lookups, "tools": full})}
	var good []catalog.ProfileOp
	for round := range corrections + 1 {
		var out struct {
			Operations []json.RawMessage `json:"operations"`
		}
		text, err := a.ask(ctx, describeSystem, turns, &out)
		if errors.Is(err, ErrModel) {
			break
		} else if err != nil {
			return nil, nil, err
		}
		ops, unread := readOperations(out.Operations)
		problems, doubts := compare(ops, some, tools)
		if problems = append(unread, problems...); len(problems) == 0 && (len(doubts) == 0 || round > 0) {
			return ops, doubts, nil
		}
		good = slices.DeleteFunc(ops, func(op catalog.ProfileOp) bool { return len(op.Compare(tools).Errors) > 0 })
		reply := "Correct this and reply with all operations of the list again:\n" + strings.Join(problems, "\n")
		if round == 0 && len(doubts) > 0 {
			reply += "\nLook at these again. Change what is wrong; where it is right, say why in note:\n" + strings.Join(doubts, "\n")
		}
		turns = append(turns[:1], text, reply)
	}
	return a.settle(good, some, tools)
}

func readOperations(raw []json.RawMessage) (ops []catalog.ProfileOp, problems []string) {
	for _, r := range raw {
		var op catalog.ProfileOp
		if err := strict(string(r), &op); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", clip(string(r), 80), err))
			continue
		}
		ops = append(ops, op)
	}
	return ops, problems
}

func strict(text string, out any) error {
	d := json.NewDecoder(strings.NewReader(text))
	d.DisallowUnknownFields()
	return d.Decode(out)
}

// settle keeps what was right after the last correction. The rest stays
// undescribed, and with that closed.
func (a *Agent) settle(good []catalog.ProfileOp, some []catalog.Described, tools map[string]catalog.Described) ([]catalog.ProfileOp, []string, error) {
	kept, doubts := map[string]bool{}, []string(nil)
	good = slices.DeleteFunc(good, func(op catalog.ProfileOp) bool {
		again := kept[op.Op]
		kept[op.Op] = true
		return again
	})
	for _, op := range good {
		doubts = append(doubts, op.Compare(tools).Doubts...)
	}
	for _, t := range some {
		if !kept[t.Name] {
			doubts = append(doubts, t.Name+": the model gave no usable description, so it stays closed")
		}
	}
	return good, doubts, nil
}

func compare(ops []catalog.ProfileOp, some []catalog.Described, tools map[string]catalog.Described) (problems, doubts []string) {
	seen := map[string]bool{}
	for _, op := range ops {
		if seen[op.Op] {
			problems = append(problems, op.Op+": described twice")
		}
		seen[op.Op] = true
		f := op.Compare(tools)
		problems, doubts = append(problems, f.Errors...), append(doubts, f.Doubts...)
	}
	for _, t := range some {
		if !seen[t.Name] {
			problems = append(problems, t.Name+": not described")
		}
	}
	if len(ops) > len(some) {
		problems = append(problems, "describe only the tools of the list")
	}
	return problems, doubts
}

// ask reads the model's answer into out. An answer that is no JSON of the
// form asked for is put to the model again once.
func (a *Agent) ask(ctx context.Context, system string, turns []string, out any) (string, error) {
	var last error
	for range 2 {
		text, err := a.Model.Answer(ctx, system, turns)
		if err != nil {
			return "", err
		}
		if last = strict(strip(text), out); last == nil {
			return text, nil
		}
		turns = append(slices.Clone(turns), text, "That is not the JSON asked for: "+last.Error()+". Reply with the JSON only.")
	}
	return "", fmt.Errorf("%w: %w", ErrModel, last)
}

func strip(text string) string {
	i, j := strings.Index(text, "{"), strings.LastIndex(text, "}")
	if i < 0 || j < i {
		return text
	}
	return text[i : j+1]
}

func encode(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func clip(s string, most int) string {
	if r := []rune(s); len(r) > most {
		return string(r[:most]) + "…"
	}
	return s
}

func stringOf(v *canonical.Value) string {
	if v == nil || !v.IsString() {
		return ""
	}
	return v.Str()
}

func argumentsOf(t catalog.Described) []string {
	properties := t.Schema().Get("properties")
	if properties == nil {
		return nil
	}
	var names []string
	for _, m := range properties.Members() {
		names = append(names, m.Name)
	}
	return names
}

func requiredOf(t catalog.Described) []string {
	list := t.Schema().Get("required")
	if list == nil {
		return nil
	}
	var names []string
	for _, i := range list.Items() {
		names = append(names, stringOf(i))
	}
	return names
}

func schemaText(t catalog.Described) json.RawMessage {
	b, err := canonical.EncodeLossy(t.Raw)
	if err != nil {
		return json.RawMessage(encode(t.Name))
	}
	return b
}

// outline shortens an answer: the model needs its form, not its data.
func outline(answer []byte) any {
	var v any
	if json.Unmarshal(answer, &v) != nil {
		return clip(string(answer), 600)
	}
	return shorten(v, 0)
}

const (
	outlineItems = 12
	outlineDepth = 6
)

func shorten(v any, depth int) any {
	if depth > outlineDepth {
		return "…"
	}
	switch v := v.(type) {
	case string:
		return clip(v, 80)
	case []any:
		short := make([]any, 0, outlineItems)
		for _, i := range v[:min(len(v), outlineItems)] {
			short = append(short, shorten(i, depth+1))
		}
		return short
	case map[string]any:
		for k := range v {
			v[k] = shorten(v[k], depth+1)
		}
	}
	return v
}
