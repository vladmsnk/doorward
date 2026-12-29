// Package patch is the only way the rule set changes (spec/patch.md):
// the patch format, its signature, the checks before it is accepted, and
// how an accepted patch changes the rule set.
package patch

import (
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

const Type = "doorward.patch.v1"

const (
	Widen    = "widen"
	Narrow   = "narrow"
	ObserveC = "observe"
	Revoke   = "revoke"
	Settings = "settings"
	Approve  = "approve"
)

type Call struct {
	Agent  string `json:"agent"`
	Server string `json:"server"`
	Op     string `json:"op"`
	Object string `json:"object,omitempty"`
	Person string `json:"person,omitempty"`
}

type SelfTest struct {
	Deny  []Call `json:"deny,omitempty"`
	Allow []Call `json:"allow,omitempty"`
}

type Mode struct {
	Server string `json:"server"`
	Mode   string `json:"mode"`
}

type Patch struct {
	Type     string                 `json:"type"`
	Class    string                 `json:"class"`
	Issued   string                 `json:"issued"`
	Expires  string                 `json:"expires,omitempty"`
	Rules    []policy.Rule          `json:"rules,omitempty"`
	Revoke   string                 `json:"revoke,omitempty"`
	Modes    []Mode                 `json:"modes,omitempty"`
	Catalog  []catalog.Confirmation `json:"catalog,omitempty"`
	Approve  []policy.Approval      `json:"approve,omitempty"`
	Evidence []int64                `json:"evidence,omitempty"`
	SelfTest *SelfTest              `json:"self_test,omitempty"`
	Note     string                 `json:"note,omitempty"`
}

var (
	ErrMalformed = errors.New("patch: malformed")
	ErrEmpty     = errors.New("patch: empty")
)

// Members allowed at each level. A name not listed, in any letter case,
// is refused: encoding/json would otherwise match "Agent" to "agent".
var (
	topMembers     = set("type", "class", "issued", "expires", "rules", "revoke", "modes", "catalog", "approve", "evidence", "self_test", "note")
	ruleMembers    = set("agent", "server", "ops", "objects", "except", "people", "effect")
	callMembers    = set("agent", "server", "op", "object", "person")
	testMembers    = set("deny", "allow")
	modeMembers    = set("server", "mode")
	approveMembers = set("agent", "person", "server", "tool", "args")
	confirmMembers = set("server", "op", "digest", "tier", "object_arg", "object_args", "op_arg", "variants", "text",
		"op_default", "op_present", "variant_objects", "also_objects", "lookups", "refuse", "answers")
	answerMembers = set("variants", "each", "object", "as")
	textMembers   = set("arg", "as")
	lookupMembers = set("tool", "arg", "with", "take", "absent")
)

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

func only(v *canonical.Value, allowed map[string]bool) bool {
	if v == nil || !v.IsObject() {
		return false
	}
	for _, m := range v.Members() {
		if !allowed[m.Name] {
			return false
		}
	}
	return true
}

func eachOnly(v *canonical.Value, allowed map[string]bool) bool {
	if v == nil {
		return true
	}
	if v.Kind() != canonical.Array {
		return false
	}
	for _, it := range v.Items() {
		if !only(it, allowed) {
			return false
		}
	}
	return true
}

func validLookups(v *canonical.Value) bool {
	if v == nil {
		return true
	}
	if !v.IsObject() {
		return false
	}
	for _, m := range v.Members() {
		if !only(m.Value, lookupMembers) {
			return false
		}
	}
	return true
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Parse reads a canonical patch payload and checks its form.
func Parse(payload []byte) (Patch, error) {
	var p Patch
	v, err := canonical.Parse(payload)
	if err != nil || !only(v, topMembers) || !eachOnly(v.Get("rules"), ruleMembers) ||
		!eachOnly(v.Get("approve"), approveMembers) || !eachOnly(v.Get("modes"), modeMembers) || !eachOnly(v.Get("catalog"), confirmMembers) {
		return p, ErrMalformed
	}
	if confirmed := v.Get("catalog"); confirmed != nil {
		for _, c := range confirmed.Items() {
			if text := c.Get("text"); text != nil && !only(text, textMembers) {
				return p, ErrMalformed
			}
			if !validLookups(c.Get("lookups")) || !eachOnly(c.Get("answers"), answerMembers) {
				return p, ErrMalformed
			}
		}
	}
	if st := v.Get("self_test"); st != nil && (!only(st, testMembers) || !eachOnly(st.Get("deny"), callMembers) || !eachOnly(st.Get("allow"), callMembers)) {
		return p, ErrMalformed
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return p, ErrMalformed
	}
	return p, p.validate()
}

func (p Patch) validate() error {
	if p.Type != Type {
		return ErrMalformed
	}
	if _, err := time.Parse(time.RFC3339, p.Issued); err != nil {
		return ErrMalformed
	}
	if p.Expires != "" {
		if _, err := time.Parse(time.RFC3339, p.Expires); err != nil {
			return ErrMalformed
		}
	}
	for _, r := range p.Rules {
		if r.Agent == "" || r.Server == "" || len(r.Ops) == 0 || hasEmpty(r.Ops) || hasEmpty(r.Objects) || hasEmpty(r.People) || hasEmpty(r.Except) ||
			(len(r.Except) > 0 && r.Effect != policy.Allow) {
			return ErrMalformed
		}
	}
	for _, s := range p.Evidence {
		if s < 1 {
			return ErrMalformed
		}
	}
	if len(p.Approve) > 0 && p.Class != Approve {
		return ErrMalformed
	}
	effect := map[string]string{Widen: policy.Allow, Narrow: policy.Deny, ObserveC: policy.Watch}
	switch p.Class {
	case Widen, Narrow, ObserveC:
		if p.Revoke != "" || len(p.Modes) > 0 || len(p.Catalog) > 0 {
			return ErrMalformed
		}
		for _, r := range p.Rules {
			if r.Effect != effect[p.Class] {
				return ErrMalformed
			}
		}
		if len(p.Rules) == 0 {
			return ErrEmpty
		}
	case Revoke:
		if len(p.Rules) > 0 || len(p.Modes) > 0 || len(p.Catalog) > 0 {
			return ErrMalformed
		}
		if p.Revoke == "" {
			return ErrEmpty
		}
		if !hex64.MatchString(p.Revoke) {
			return ErrMalformed
		}
	case Settings:
		if len(p.Rules) > 0 || p.Revoke != "" {
			return ErrMalformed
		}
		for _, m := range p.Modes {
			if m.Server == "" || (m.Mode != policy.Observe && m.Mode != policy.Enforce) {
				return ErrMalformed
			}
		}
		for _, c := range p.Catalog {
			if c.Server == "" || c.Op == "" || !catalog.ValidTier(c.Tier) || !hex64.MatchString(c.Digest) || c.Valid() != nil {
				return ErrMalformed
			}
		}
		if len(p.Modes) == 0 && len(p.Catalog) == 0 {
			return ErrEmpty
		}
	case Approve:
		if len(p.Rules) > 0 || p.Revoke != "" || len(p.Modes) > 0 || len(p.Catalog) > 0 || p.Expires == "" {
			return ErrMalformed
		}
		for _, a := range p.Approve {
			if a.Agent == "" || a.Server == "" || a.Tool == "" || !hex64.MatchString(a.Args) {
				return ErrMalformed
			}
		}
		if len(p.Approve) == 0 {
			return ErrEmpty
		}
	default:
		return ErrMalformed
	}
	return nil
}

func hasEmpty(xs []string) bool {
	for _, x := range xs {
		if x == "" {
			return true
		}
	}
	return false
}

// Encode returns the canonical payload of p.
func Encode(p Patch) ([]byte, error) { return canonical.Marshal(p) }

// Digest is the SHA-256 of a canonical payload.
func Digest(payload []byte) string { return record.HashOf(payload) }

// Agents returns every agent the rules of p name.
func (p Patch) Agents() []string {
	var out []string
	for _, r := range p.Rules {
		out = append(out, r.Agent)
	}
	return out
}
