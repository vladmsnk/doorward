package adapt

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/policy"
)

// unreadCall is a call the policy grants and the description cannot read.
type unreadCall struct {
	Tool   string `json:"tool"`
	Args   any    `json:"args"`
	Reason string `json:"reason"`
}

// reread has the model look again at the descriptions that refuse a call
// the policy grants. No rule could open such a call. A new description
// replaces the old one only if it has no errors and reads more of them.
func (a *Agent) reread(ctx context.Context, in Input, s survey, cases []Case, d *Draft) error {
	calls := map[string][]Case{}
	for _, o := range a.unread(ctx, in.Name, d.Profile, cases) {
		known := slices.ContainsFunc(in.Known.Operations, func(op catalog.ProfileOp) bool { return op.Op == o.Tool })
		if !known {
			calls[o.Tool] = append(calls[o.Tool], o.Case)
		}
	}
	tools := map[string]catalog.Described{}
	for _, t := range in.Tools {
		tools[t.Name] = t
	}
	var at []int
	for i, op := range d.Profile.Operations {
		if len(calls[op.Op]) > 0 {
			at = append(at, i)
		}
	}
	errs := make([]error, len(at))
	better := make([]catalog.ProfileOp, len(at))
	each(len(at), func(k int) {
		old := d.Profile.Operations[at[k]]
		better[k], errs[k] = a.readAgain(ctx, in.Name, s, d.Profile, old, calls[old.Op], tools)
	})
	for k, i := range at {
		if errs[k] != nil {
			return errs[k]
		}
		if left := a.unread(ctx, in.Name, with(d.Profile, better[k]), calls[better[k].Op]); len(left) > 0 {
			d.Doubts = append(d.Doubts, fmt.Sprintf("%s: %d calls the policy seems to grant are refused because they cannot be read, for example %s", better[k].Op, len(left), left[0].Args))
		}
		d.Profile.Operations[i] = better[k]
	}
	if len(at) > 0 {
		a.say("%d descriptions looked at again, because they refused calls the policy grants", len(at))
	}
	return nil
}

func (a *Agent) readAgain(ctx context.Context, server string, s survey, p catalog.Profile, old catalog.ProfileOp, cases []Case, tools map[string]catalog.Described) (catalog.ProfileOp, error) {
	calls := make([]unreadCall, 0, len(cases))
	before := a.unread(ctx, server, p, cases)
	for _, o := range before {
		calls = append(calls, unreadCall{o.Tool, o.Args, o.Reason})
	}
	turns := []string{encode(map[string]any{"scheme": s.Scheme, "lookups": s.Lookups, "tools": []any{schemaText(tools[old.Op])}}),
		encode(map[string]any{"operations": []catalog.ProfileOp{old}}), rereading + encode(calls)}
	var out struct {
		Operations []catalog.ProfileOp `json:"operations"`
	}
	if _, err := a.ask(ctx, describeSystem, turns, &out); errors.Is(err, ErrModel) {
		return old, nil
	} else if err != nil {
		return old, err
	}
	if len(out.Operations) != 1 || out.Operations[0].Op != old.Op || len(out.Operations[0].Compare(tools).Errors) > 0 {
		return old, nil
	}
	op, _ := p.Place(out.Operations[0].OnlyNamed())
	if len(a.unread(ctx, server, with(p, op), cases)) >= len(before) {
		return old, nil
	}
	return op, nil
}

const rereading = `The policy grants these calls, and this description refuses them before any rule is asked: "call_not_read" means that no variant fits or an argument of "refuse" is there, "object_invalid" that a part is missing, is no plain name, or is not found by its lookup. Mark a part optional where the tool works without it, and give every mode of the tool a variant. Do not leave out an argument that decides what is touched. If a call names a thing that does not exist, the refusal is right. Reply with the operation in the same form.
`

// unread gives the cases the policy allows and no rule could.
func (a *Agent) unread(ctx context.Context, server string, p catalog.Profile, cases []Case) []Outcome {
	granted := slices.DeleteFunc(slices.Clone(cases), func(c Case) bool { return c.Expect != policy.Allow })
	return slices.DeleteFunc(a.outcomes(ctx, server, p, nil, granted), func(o Outcome) bool {
		return o.Reason != catalog.NotRead && o.Reason != catalog.ObjectInvalid
	})
}

func with(p catalog.Profile, op catalog.ProfileOp) catalog.Profile {
	p.Operations = slices.Clone(p.Operations)
	for i := range p.Operations {
		if p.Operations[i].Op == op.Op {
			p.Operations[i] = op
		}
	}
	return p
}
