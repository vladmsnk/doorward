package catalog

import (
	"errors"
	"slices"
	"strings"
	"unicode"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

const (
	TextSQL        = "sql"
	TextKubernetes = "kubernetes"

	// Unsaid stands in an object for an optional part the call left out.
	Unsaid = "-"
	// Separator joins the parts of an object, VariantSign an operation and
	// its variant.
	Separator   = "/"
	VariantSign = ":"

	NotRead       = "call_not_read"
	ObjectInvalid = "object_invalid"
)

// Text names the argument whose text holds what a call acts on, and the
// reader of that text.
type Text struct {
	Arg string `json:"arg"`
	As  string `json:"as"`
}

// Found is one thing a text acts on: a variant of the operation, if the
// text tells them apart, and the parts of the object.
type Found struct {
	Variant string
	Object  []string
}

// TextReader lists everything a text acts on, or refuses a text it does
// not read with certainty.
type TextReader func(text string) ([]Found, error)

// Target is one thing a call does. Built says that the object was built
// from parts, which object patterns apply to.
type Target struct {
	Op, Tool, Tier, Object string
	HasObject, Built       bool
}

var ErrReading = errors.New("catalog: unusable description of how to read a call")

// Valid checks the members that say how to read a call.
func (c Confirmation) Valid() error {
	ways := 0
	for _, used := range []bool{c.ObjectArg != "", len(c.ObjectArgs) > 0, c.Text != nil} {
		if used {
			ways++
		}
	}
	byText := c.Text != nil && c.Text.As == TextSQL
	switch {
	case ways > 1, c.Text != nil && c.OpArg != "", (c.OpArg != "" || byText) != (len(c.Variants) > 0):
		return ErrReading
	case c.Text != nil && (c.Text.Arg == "" || (c.Text.As != TextSQL && c.Text.As != TextKubernetes)):
		return ErrReading
	}
	for i, a := range c.ObjectArgs {
		if name := strings.TrimSuffix(a, "?"); name == "" || slices.Contains(c.ObjectArgs[:i], a) {
			return ErrReading
		}
	}
	for v, tier := range c.Variants {
		if v == "" || !ValidTier(tier) {
			return ErrReading
		}
	}
	return nil
}

// Read lists what one call does. A call it cannot read gives a reason and
// no targets: guessing would let the server read it differently.
func (c Confirmation) Read(args *canonical.Value, readers map[string]TextReader) ([]Target, string) {
	if c.Text != nil {
		return c.readText(args, readers[c.Text.As])
	}
	t := Target{Op: c.Op, Tool: c.Op, Tier: c.Tier}
	if c.OpArg != "" {
		v, ok := argument(args, c.OpArg)
		if !ok || v == nil || !v.IsString() || c.Variants[v.Str()] == "" {
			return nil, NotRead
		}
		t.Op, t.Tier = c.Op+VariantSign+v.Str(), c.Variants[v.Str()]
	}
	switch {
	case c.ObjectArg != "":
		v, ok := argument(args, c.ObjectArg)
		if !ok || (v != nil && !v.IsString()) {
			return nil, ObjectInvalid
		}
		if v != nil {
			t.Object, t.HasObject = v.Str(), true
		}
	case len(c.ObjectArgs) > 0:
		object, ok := c.build(args)
		if !ok {
			return nil, ObjectInvalid
		}
		t.Object, t.HasObject, t.Built = object, true, true
	}
	return []Target{t}, ""
}

func (c Confirmation) build(args *canonical.Value) (string, bool) {
	var parts []string
	for i, a := range c.ObjectArgs {
		name, optional := strings.CutSuffix(a, "?")
		v, ok := argument(args, name)
		if !ok {
			return "", false
		}
		if v == nil || (v.IsString() && v.Str() == "") {
			if !optional {
				return "", false
			}
			parts = append(parts, Unsaid)
			continue
		}
		s, ok := scalar(v)
		if !ok {
			return "", false
		}
		// Only the last part may be a path of its own, as a branch is.
		segments := []string{s}
		if i == len(c.ObjectArgs)-1 {
			segments = strings.Split(s, Separator)
		}
		parts = append(parts, segments...)
		if slices.ContainsFunc(segments, unusable) {
			return "", false
		}
	}
	return strings.Join(parts, Separator), true
}

func (c Confirmation) readText(args *canonical.Value, read TextReader) ([]Target, string) {
	v, ok := argument(args, c.Text.Arg)
	if !ok || v == nil || !v.IsString() || read == nil {
		return nil, NotRead
	}
	found, err := read(v.Str())
	if err != nil || len(found) == 0 {
		return nil, NotRead
	}
	var targets []Target
	for _, f := range found {
		t := Target{Op: c.Op, Tool: c.Op, Tier: c.Tier, Built: true, HasObject: len(f.Object) > 0, Object: strings.Join(f.Object, Separator)}
		if len(c.Variants) > 0 {
			tier, listed := c.Variants[f.Variant]
			if !listed {
				return nil, NotRead
			}
			t.Op, t.Tier = c.Op+VariantSign+f.Variant, tier
		}
		for _, part := range f.Object {
			if part != Unsaid && unusable(part) {
				return nil, ObjectInvalid
			}
		}
		if !slices.Contains(targets, t) {
			targets = append(targets, t)
		}
	}
	return targets, ""
}

// argument finds a value by its path, names joined by ".". It fails if a
// name on the way is present in another letter case, which a folding
// server would read, or if a value on the way is not an object.
func argument(args *canonical.Value, path string) (*canonical.Value, bool) {
	v := args
	for _, name := range strings.Split(path, ".") {
		if v == nil {
			return nil, true
		}
		if !v.IsObject() {
			return nil, false
		}
		for _, m := range v.Members() {
			if m.Name != name && canonical.FoldKey(m.Name) == canonical.FoldKey(name) {
				return nil, false
			}
		}
		v = v.Get(name)
	}
	return v, true
}

func scalar(v *canonical.Value) (string, bool) {
	if v.IsString() {
		return v.Str(), true
	}
	text := v.Text()
	return text, v.Kind() == canonical.Number && text != "" && strings.Trim(text, "0123456789") == ""
}

// unusable refuses a part that could mean another object once a server
// puts it into an address or a path.
func unusable(part string) bool {
	return part == "" || part == Unsaid || part == "." || part == ".." || part == "*" || strings.TrimSpace(part) != part ||
		strings.ContainsFunc(part, func(r rune) bool { return strings.ContainsRune(`/\?#%`, r) || unicode.IsControl(r) })
}
