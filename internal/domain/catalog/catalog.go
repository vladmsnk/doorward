// Package catalog holds what servers offer and what people confirmed
// about it, and gives each call its tier (spec/catalog.md).
package catalog

import (
	"errors"
	"slices"
	"strings"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

const (
	Read        = "read"
	Write       = "write"
	Critical    = "critical"
	Protocol    = "protocol"
	Unconfirmed = "unconfirmed"
)

// Confirmation is a person's statement about one operation, carried by a
// settings patch.
type Confirmation struct {
	Server    string `json:"server"`
	Op        string `json:"op"`
	Digest    string `json:"digest"`
	Tier      string `json:"tier"`
	ObjectArg string `json:"object_arg,omitempty"`
	// How to read a call whose object or operation is not one argument
	// (spec/catalog.md).
	ObjectArgs []string          `json:"object_args,omitempty"`
	OpArg      string            `json:"op_arg,omitempty"`
	Variants   map[string]string `json:"variants,omitempty"`
	Text       *Text             `json:"text,omitempty"`
}

func ValidTier(t string) bool { return t == Read || t == Write || t == Critical }

// InForce returns a confirmation while its digest is what the server
// describes now, else nil (R-10).
func InForce(observed *record.Tool, confirmed *Confirmation) *Confirmation {
	if observed == nil || confirmed == nil || confirmed.Digest != observed.Digest {
		return nil
	}
	return confirmed
}

// TierOf gives the tier of a variant, or of the operation itself for "".
func (c *Confirmation) TierOf(variant string) string {
	switch {
	case c == nil:
		return Unconfirmed
	case variant == "":
		return c.Tier
	case c.Variants[variant] == "":
		return Unconfirmed
	}
	return c.Variants[variant]
}

// HasObject reports whether calls of the operation have an object.
func (c *Confirmation) HasObject() bool {
	return c != nil && (c.ObjectArg != "" || c.BuildsObject())
}

// Reads says in one line how calls of the operation are read.
func (c *Confirmation) Reads() string {
	switch {
	case c == nil:
		return ""
	case c.Text != nil:
		return c.Text.As + " in " + c.Text.Arg
	case c.OpArg != "":
		return strings.TrimSpace("by " + c.OpArg + ": " + c.ObjectArg + strings.Join(c.ObjectArgs, Separator))
	}
	return c.ObjectArg + strings.Join(c.ObjectArgs, Separator)
}

// BuildsObject reports whether objects are built from parts, which
// patterns apply to.
func (c *Confirmation) BuildsObject() bool {
	return c != nil && (len(c.ObjectArgs) > 0 || c.Text != nil)
}

// Suggest is the tier offered to the person who confirms; never used to
// decide.
func Suggest(t record.Tool) string {
	switch {
	case t.Destructive:
		return Critical
	case t.ReadOnly:
		return Read
	}
	return Write
}

var ErrNotToolList = errors.New("catalog: not a tools/list result")

// ToolsFromAnswer reads the tools of one tools/list JSON-RPC answer.
func ToolsFromAnswer(answer []byte) ([]record.Tool, error) {
	v, err := canonical.Parse(answer)
	if err != nil {
		return nil, ErrNotToolList
	}
	list := v.Get("result").Get("tools")
	if list == nil || list.Kind() != canonical.Array {
		return nil, ErrNotToolList
	}
	var tools []record.Tool
	for _, t := range list.Items() {
		name := t.Get("name")
		if name == nil || !name.IsString() {
			continue
		}
		enc, err := canonical.EncodeLossy(t)
		if err != nil {
			continue
		}
		ann := t.Get("annotations")
		tools = append(tools, record.Tool{
			Name:        name.Str(),
			Digest:      record.HashOf(enc),
			ReadOnly:    isTrue(ann.Get("readOnlyHint")),
			Destructive: isTrue(ann.Get("destructiveHint")),
		})
	}
	slices.SortFunc(tools, func(a, b record.Tool) int { return strings.Compare(a.Name, b.Name) })
	return tools, nil
}

func isTrue(v *canonical.Value) bool { return v != nil && v.Kind() == canonical.Bool && v.Bool() }

// Merge adds the tools of a page of a paginated tools/list to those seen
// so far in the same listing; a later page wins for a name seen twice.
func Merge(seen, page []record.Tool) []record.Tool {
	byName := map[string]record.Tool{}
	for _, t := range append(slices.Clone(seen), page...) {
		byName[t.Name] = t
	}
	out := make([]record.Tool, 0, len(byName))
	for _, t := range byName {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b record.Tool) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Same reports whether two tool sets are equal.
func Same(a, b []record.Tool) bool { return slices.Equal(a, b) }
