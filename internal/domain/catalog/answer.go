package catalog

import (
	"slices"
	"strings"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

// Answer describes things an operation's answers hold (spec/answers.md).
type Answer struct {
	Variants []string `json:"variants,omitempty"`
	Each     string   `json:"each,omitempty"`
	Object   []string `json:"object"`
	As       string   `json:"as,omitempty"`
}

// Reasons why an answer is withheld without asking the rules.
const (
	AnswerNotRead  = "answer_not_read"
	AnswerTooLarge = "answer_too_large"
)

const maxThings = 1000

// Thing is an object an answer holds and the operation that reads it.
type Thing struct{ Op, Object string }

func (a Answer) valid(variants map[string]string) error {
	for _, v := range a.Variants {
		if variants[v] == "" {
			return unfit("answers names the variant %q, which has no tier", v)
		}
	}
	if a.Each != "" && !strings.HasSuffix(a.Each, eachMark) {
		return unfit("each %q ends in no list ([])", a.Each)
	}
	for i, step := range strings.Split(a.Each, ".") {
		if name := strings.TrimSuffix(step, eachMark); a.Each != "" && (strings.Contains(name, eachMark) || (name == "" && i > 0)) {
			return unfit("each %q is no path", a.Each)
		}
	}
	if len(a.Object) == 0 {
		return unfit("answers has an entry without an object")
	}
	for _, s := range a.Object {
		if p, ok := partOf(s); !ok || p.lookup != "" || strings.Contains(p.path, eachMark) {
			return unfit("the part %q of an answer has no usable form", s)
		}
	}
	return nil
}

// AnswersOf gives the descriptions that apply to an operation as records
// name it, each with the operation its things are judged as.
func (c *Confirmation) AnswersOf(op string) []Answer {
	if c == nil {
		return nil
	}
	var out []Answer
	variant := strings.TrimPrefix(strings.TrimPrefix(op, c.Op), VariantSign)
	for _, a := range c.Answers {
		if len(a.Variants) > 0 && !slices.Contains(a.Variants, variant) {
			continue
		}
		if a.As == "" {
			a.As = op
		}
		out = append(out, a)
	}
	return out
}

// Things lists what an answer holds, each once. A reason means that it
// cannot be said: the answer is then nobody's to see.
func Things(described []Answer, contents []*canonical.Value) ([]Thing, string) {
	var out []Thing
	have := map[Thing]bool{}
	for _, content := range contents {
		for _, a := range described {
			found, ok := walk(content, a.Each)
			if !ok {
				return nil, AnswerNotRead
			}
			for _, v := range found {
				object, ok := a.objectOf(v)
				if !ok {
					return nil, AnswerNotRead
				}
				t := Thing{a.As, object}
				if have[t] {
					continue
				}
				if len(out) == maxThings {
					return nil, AnswerTooLarge
				}
				have[t] = true
				out = append(out, t)
			}
		}
	}
	return out, ""
}

// walk follows each to the things. A list that is null holds none; one
// that is not there means the answer is not as described.
func walk(v *canonical.Value, each string) ([]*canonical.Value, bool) {
	at := []*canonical.Value{v}
	if each == "" {
		return at, v.IsObject()
	}
	for _, step := range strings.Split(each, ".") {
		name, list := strings.CutSuffix(step, eachMark)
		var next []*canonical.Value
		for _, v := range at {
			if name != "" {
				var ok bool
				if v, ok = member(v, name); !ok || v == nil {
					return nil, false
				}
			}
			switch {
			case v.Kind() == canonical.Null:
			case !list:
				next = append(next, v)
			case v.Kind() != canonical.Array:
				return nil, false
			default:
				next = append(next, v.Items()...)
			}
		}
		at = next
	}
	return at, true
}

func (a Answer) objectOf(v *canonical.Value) (string, bool) {
	if !v.IsObject() {
		return "", false
	}
	var parts []string
	for _, s := range a.Object {
		p, _ := partOf(s)
		if p.constant != "" {
			parts = append(parts, p.constant)
			continue
		}
		texts, ok := collect(v, strings.Split(p.path, "."), nil)
		if !ok || len(texts) != 1 || (texts[0] == "" && !p.optional) {
			return "", false
		}
		if texts[0] == "" {
			parts = append(parts, p.missing)
			continue
		}
		segments := strings.Split(texts[0], Separator)
		if slices.ContainsFunc(segments, unusable) {
			return "", false
		}
		parts = append(parts, segments...)
	}
	return strings.Join(parts, Separator), true
}
