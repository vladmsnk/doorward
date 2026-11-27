package canonical

import (
	"encoding/json"
	"math"
	"slices"
	"unicode/utf16"
)

// Transform returns the canonical form of a JSON text.
func Transform(in []byte) ([]byte, error) {
	v, err := Parse(in)
	if err != nil {
		return nil, err
	}
	return Encode(v)
}

// Encode writes v canonically. It refuses a value holding a number that
// is not exact (P-1).
func Encode(v *Value) ([]byte, error) {
	if !v.Exact() {
		return nil, ErrNumberNotExact
	}
	return appendValue(nil, v)
}

// EncodeLossy writes v with every number as its nearest double, as plain
// RFC 8785 does. Never use its output as a hash of arguments.
func EncodeLossy(v *Value) ([]byte, error) {
	return appendValue(nil, v)
}

// Marshal encodes a Go value with encoding/json and returns its canonical
// form. For doorward's own records and patches.
func Marshal(x any) ([]byte, error) {
	raw, err := json.Marshal(x)
	if err != nil {
		return nil, err
	}
	return Transform(raw)
}

func appendValue(out []byte, v *Value) ([]byte, error) {
	switch v.kind {
	case Null:
		return append(out, "null"...), nil
	case Bool:
		if v.boolean {
			return append(out, "true"...), nil
		}
		return append(out, "false"...), nil
	case Number:
		if math.IsInf(v.num, 0) || math.IsNaN(v.num) {
			return nil, ErrNumberNotExact
		}
		return append(out, formatNumber(v.num)...), nil
	case String:
		return appendString(out, v.str), nil
	case Array:
		out = append(out, '[')
		for i, it := range v.items {
			if i > 0 {
				out = append(out, ',')
			}
			var err error
			if out, err = appendValue(out, it); err != nil {
				return nil, err
			}
		}
		return append(out, ']'), nil
	}
	members := slices.Clone(v.members)
	slices.SortFunc(members, func(a, b Member) int { return compareUTF16(a.Name, b.Name) })
	out = append(out, '{')
	for i, m := range members {
		if i > 0 {
			out = append(out, ',')
		}
		out = appendString(out, m.Name)
		out = append(out, ':')
		var err error
		if out, err = appendValue(out, m.Value); err != nil {
			return nil, err
		}
	}
	return append(out, '}'), nil
}

func compareUTF16(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

const hexDigits = "0123456789abcdef"

func appendString(out []byte, s string) []byte {
	out = append(out, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			out = append(out, '\\', '"')
		case '\\':
			out = append(out, '\\', '\\')
		case '\b':
			out = append(out, '\\', 'b')
		case '\f':
			out = append(out, '\\', 'f')
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		default:
			if c < 0x20 {
				out = append(out, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
			} else {
				out = append(out, c)
			}
		}
	}
	return append(out, '"')
}
