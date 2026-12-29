package catalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

type ProfileOp struct {
	Op        string `json:"op"`
	Tier      string `json:"tier"`
	ObjectArg string `json:"object_arg,omitempty"`
	Reading
	Permission string `json:"permission,omitempty"`
	Note       string `json:"note,omitempty"`
}

// Profile is a reviewed description of one kind of service.
type Profile struct {
	Profile    string      `json:"profile"`
	Source     string      `json:"source"`
	Operations []ProfileOp `json:"operations"`
	Roles      []Role      `json:"roles,omitempty"`
}

// Role is a ready set of grants. Its objects are templates: "{object}" is
// the object a person grants, "{parent}" that object without its last part.
type Role struct {
	Role  string      `json:"role"`
	Note  string      `json:"note,omitempty"`
	Rules []RoleGrant `json:"rules"`
}

type RoleGrant struct {
	Ops     []string `json:"ops"`
	Objects []string `json:"objects,omitempty"`
	Except  []string `json:"except,omitempty"`
}

// On fills the templates of a role for the given objects.
func (r Role) On(objects []string) []RoleGrant {
	fill := func(templates []string) []string {
		var out []string
		for _, t := range templates {
			for _, o := range objects {
				parent := o
				if i := strings.LastIndex(o, Separator); i > 0 {
					parent = o[:i]
				}
				if s := strings.NewReplacer("{object}", o, "{parent}", parent).Replace(t); !slices.Contains(out, s) {
					out = append(out, s)
				}
			}
		}
		return out
	}
	out := make([]RoleGrant, 0, len(r.Rules))
	for _, g := range r.Rules {
		out = append(out, RoleGrant{Ops: g.Ops, Objects: fill(g.Objects), Except: fill(g.Except)})
	}
	return out
}

func (p Profile) Role(name string) (Role, bool) {
	i := slices.IndexFunc(p.Roles, func(r Role) bool { return r.Role == name })
	if i < 0 {
		return Role{}, false
	}
	return p.Roles[i], true
}

// validRoles: a role names only operations of the profile, a variant where
// the operation has them, and objects only as templates.
func (p Profile) validRoles() error {
	ops := map[string]bool{}
	for _, op := range p.Operations {
		if len(op.Variants) == 0 {
			ops[op.Op] = true
		}
		for v := range op.Variants {
			ops[op.Op+VariantSign+v] = true
		}
	}
	for i, r := range p.Roles {
		if r.Role == "" || len(r.Rules) == 0 || slices.ContainsFunc(p.Roles[:i], func(o Role) bool { return o.Role == r.Role }) {
			return fmt.Errorf("%w: role %q", ErrProfile, r.Role)
		}
		for _, g := range r.Rules {
			for _, op := range g.Ops {
				if !ops[op] {
					return fmt.Errorf("%w: role %q names %q, which is no operation of the profile", ErrProfile, r.Role, op)
				}
			}
			if len(g.Ops) == 0 {
				return fmt.Errorf("%w: role %q", ErrProfile, r.Role)
			}
		}
	}
	return nil
}

var ErrProfile = errors.New("catalog: invalid profile")

func ParseProfile(data []byte) (Profile, error) {
	var p Profile
	if err := json.Unmarshal(data, &p); err != nil {
		return p, fmt.Errorf("%w: %w", ErrProfile, err)
	}
	seen := map[string]bool{}
	for _, op := range p.Operations {
		if op.Op == "" || !ValidTier(op.Tier) || seen[op.Op] {
			return p, fmt.Errorf("%w: operation %q", ErrProfile, op.Op)
		}
		if err := op.confirm("", "").Valid(); err != nil {
			return p, fmt.Errorf("%w: operation %q: %w", ErrProfile, op.Op, err)
		}
		seen[op.Op] = true
	}
	return p, p.validRoles()
}

// Draft confirms, for one server, every observed tool the profile names,
// with the digest the server describes now. Tools the profile does not
// name are returned as unknown and stay unconfirmed.
func Draft(server string, p Profile, observed []record.Tool) (confirmed []Confirmation, unknown []string) {
	ops := map[string]ProfileOp{}
	for _, op := range p.Operations {
		ops[op.Op] = op
	}
	for _, t := range observed {
		op, ok := ops[t.Name]
		if !ok {
			unknown = append(unknown, t.Name)
			continue
		}
		confirmed = append(confirmed, op.confirm(server, t.Digest))
	}
	return confirmed, unknown
}

func (op ProfileOp) confirm(server, digest string) Confirmation {
	return Confirmation{Server: server, Op: op.Op, Digest: digest, Tier: op.Tier, ObjectArg: op.ObjectArg, Reading: op.Reading}
}

// DraftFromHints confirms every observed tool at the tier its own hints
// suggest. The server wrote the hints, so the draft proves nothing until
// a person has read it.
func DraftFromHints(server string, observed []record.Tool) []Confirmation {
	var out []Confirmation
	for _, t := range observed {
		out = append(out, Confirmation{Server: server, Op: t.Name, Digest: t.Digest, Tier: Suggest(t)})
	}
	return out
}

// Tier is the tier of an operation as rules name it, "" when unknown.
func (p Profile) Tier(name string) string {
	tool, variant, _ := strings.Cut(name, VariantSign)
	i := slices.IndexFunc(p.Operations, func(op ProfileOp) bool { return op.Op == tool })
	switch {
	case i < 0:
		return ""
	case variant == "":
		return p.Operations[i].Tier
	}
	return p.Operations[i].Variants[variant]
}
