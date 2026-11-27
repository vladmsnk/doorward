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
}

func ValidTier(t string) bool { return t == Read || t == Write || t == Critical }

// TierOf returns the tier and object argument of an operation: the
// confirmed ones only while the confirmed digest is what the server
// describes now (R-10).
func TierOf(observed *record.Tool, confirmed *Confirmation) (tier, objectArg string) {
	if observed == nil || confirmed == nil || confirmed.Digest != observed.Digest {
		return Unconfirmed, ""
	}
	return confirmed.Tier, confirmed.ObjectArg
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
