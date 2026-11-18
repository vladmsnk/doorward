// Package redact reduces a call's arguments to their shape. The rules are
// in spec/redaction.md.
package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

var ErrNotJSON = errors.New("the arguments are not JSON in valid UTF-8")

// View returns the shape of arguments in canonical form: member names
// stay, every value becomes the name of its type (I-11).
func View(arguments []byte) ([]byte, error) {
	if len(arguments) == 0 {
		return []byte("{}"), nil
	}
	if !utf8.Valid(arguments) {
		return nil, ErrNotJSON
	}
	// UseNumber keeps a number's text, so one too large for a float64 is
	// still a number here and not an error.
	decoder := json.NewDecoder(bytes.NewReader(arguments))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil || decoder.More() {
		return nil, ErrNotJSON
	}
	raw, err := json.Marshal(shape(value))
	if err != nil {
		return nil, err
	}
	return canonical.Transform(raw)
}

func shape(value any) any {
	switch v := value.(type) {
	case map[string]any:
		members := make(map[string]any, len(v))
		for name, member := range v {
			members[name] = shape(member)
		}
		return members
	case []any:
		return distinctShapes(v)
	case string:
		return "string"
	case json.Number:
		return "number"
	case bool:
		return "boolean"
	default:
		return "null"
	}
}

// distinctShapes keeps each shape once, so that the view tells neither how
// long an array is nor how often a shape occurs in it.
func distinctShapes(elements []any) []any {
	shapes := []any{}
	seen := map[string]bool{}
	for _, element := range elements {
		s := shape(element)
		key, _ := json.Marshal(s)
		if !seen[string(key)] {
			seen[string(key)] = true
			shapes = append(shapes, s)
		}
	}
	return shapes
}
