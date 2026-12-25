// Package canonical turns JSON into the single byte sequence that doorward
// hashes and signs: RFC 8785, with numbers refused unless exact (spec/canonical.md).
package canonical

import (
	"errors"
	"strconv"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

var (
	ErrSyntax         = errors.New("canonical: not valid JSON")
	ErrInvalidUTF8    = errors.New("canonical: invalid UTF-8")
	ErrDuplicateKey   = errors.New("canonical: duplicate member name")
	ErrNumberNotExact = errors.New("canonical: number not exactly representable")
	ErrTooDeep        = errors.New("canonical: nested too deeply")
)

const maxDepth = 128

type Kind uint8

const (
	Null Kind = iota
	Bool
	Number
	String
	Array
	Object
)

type Member struct {
	Name  string
	Value *Value
}

// Value is a parsed JSON value. Member lookup is exact. Upstreams built on
// encoding/json match names case-insensitively, with Unicode folding, so
// readers of request bodies must also refuse what FoldCollision finds.
type Value struct {
	kind    Kind
	boolean bool
	str     string
	num     float64
	text    string
	exact   bool
	items   []*Value
	members []Member
}

func (v *Value) Kind() Kind   { return v.kind }
func (v *Value) Bool() bool   { return v.boolean }
func (v *Value) Str() string  { return v.str }
func (v *Value) Num() float64 { return v.num }

// Text is a number as it was written.
func (v *Value) Text() string { return v.text }

func (v *Value) Items() []*Value   { return v.items }
func (v *Value) Members() []Member { return v.members }
func (v *Value) IsString() bool    { return v.kind == String }
func (v *Value) IsObject() bool    { return v.kind == Object }
func (v *Value) Get(name string) *Value {
	if v == nil || v.kind != Object {
		return nil
	}
	for _, m := range v.members {
		if m.Name == name {
			return m.Value
		}
	}
	return nil
}

// FoldKey maps a name to the smallest rune of each rune's case-folding
// orbit, so two names encoding/json would treat as one get one key.
func FoldKey(name string) string {
	out := make([]rune, 0, len(name))
	for _, r := range name {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < least {
				least = f
			}
		}
		out = append(out, least)
	}
	return string(out)
}

// FoldCollision reports whether any object in v has two member names that
// are equal under Unicode case folding.
func (v *Value) FoldCollision() bool {
	switch v.kind {
	case Array:
		for _, it := range v.items {
			if it.FoldCollision() {
				return true
			}
		}
	case Object:
		seen := make(map[string]bool, len(v.members))
		for _, m := range v.members {
			k := FoldKey(m.Name)
			if seen[k] || m.Value.FoldCollision() {
				return true
			}
			seen[k] = true
		}
	}
	return false
}

// NewObject returns an object value with the given members.
func NewObject(m []Member) *Value { return &Value{kind: Object, members: m} }

// Exact reports whether every number in v has a value its canonical
// text keeps (P-1).
func (v *Value) Exact() bool {
	switch v.kind {
	case Number:
		return v.exact
	case Array:
		for _, it := range v.items {
			if !it.Exact() {
				return false
			}
		}
	case Object:
		for _, m := range v.members {
			if !m.Value.Exact() {
				return false
			}
		}
	}
	return true
}

// Parse reads one JSON text. Numbers that are not exact are kept and
// marked; Encode refuses them.
func Parse(in []byte) (*Value, error) {
	if !utf8.Valid(in) {
		return nil, ErrInvalidUTF8
	}
	p := parser{in: in}
	p.space()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.space()
	if p.pos != len(p.in) {
		return nil, ErrSyntax
	}
	return v, nil
}

type parser struct {
	in  []byte
	pos int
}

func (p *parser) space() {
	for p.pos < len(p.in) {
		switch p.in[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) literal(word string) bool {
	if len(p.in)-p.pos >= len(word) && string(p.in[p.pos:p.pos+len(word)]) == word {
		p.pos += len(word)
		return true
	}
	return false
}

func (p *parser) value(depth int) (*Value, error) {
	if depth > maxDepth {
		return nil, ErrTooDeep
	}
	if p.pos >= len(p.in) {
		return nil, ErrSyntax
	}
	switch c := p.in[p.pos]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		s, err := p.string()
		if err != nil {
			return nil, err
		}
		return &Value{kind: String, str: s}, nil
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	case p.literal("true"):
		return &Value{kind: Bool, boolean: true}, nil
	case p.literal("false"):
		return &Value{kind: Bool}, nil
	case p.literal("null"):
		return &Value{kind: Null}, nil
	}
	return nil, ErrSyntax
}

func (p *parser) object(depth int) (*Value, error) {
	p.pos++
	v := &Value{kind: Object, members: []Member{}}
	seen := map[string]bool{}
	p.space()
	if p.pos < len(p.in) && p.in[p.pos] == '}' {
		p.pos++
		return v, nil
	}
	for {
		p.space()
		if p.pos >= len(p.in) || p.in[p.pos] != '"' {
			return nil, ErrSyntax
		}
		name, err := p.string()
		if err != nil {
			return nil, err
		}
		p.space()
		if p.pos >= len(p.in) || p.in[p.pos] != ':' {
			return nil, ErrSyntax
		}
		p.pos++
		p.space()
		item, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		if seen[name] {
			return nil, ErrDuplicateKey
		}
		seen[name] = true
		v.members = append(v.members, Member{Name: name, Value: item})
		p.space()
		if p.pos >= len(p.in) {
			return nil, ErrSyntax
		}
		switch p.in[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return v, nil
		default:
			return nil, ErrSyntax
		}
	}
}

func (p *parser) array(depth int) (*Value, error) {
	p.pos++
	v := &Value{kind: Array, items: []*Value{}}
	p.space()
	if p.pos < len(p.in) && p.in[p.pos] == ']' {
		p.pos++
		return v, nil
	}
	for {
		p.space()
		item, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		v.items = append(v.items, item)
		p.space()
		if p.pos >= len(p.in) {
			return nil, ErrSyntax
		}
		switch p.in[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return v, nil
		default:
			return nil, ErrSyntax
		}
	}
}

func (p *parser) string() (string, error) {
	p.pos++
	var out []byte
	for {
		if p.pos >= len(p.in) {
			return "", ErrSyntax
		}
		c := p.in[p.pos]
		switch {
		case c == '"':
			p.pos++
			return string(out), nil
		case c < 0x20:
			return "", ErrSyntax
		case c != '\\':
			out = append(out, c)
			p.pos++
			continue
		}
		p.pos++
		if p.pos >= len(p.in) {
			return "", ErrSyntax
		}
		e := p.in[p.pos]
		p.pos++
		switch e {
		case '"', '\\', '/':
			out = append(out, e)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, err := p.unicodeEscape()
			if err != nil {
				return "", err
			}
			out = utf8.AppendRune(out, r)
		default:
			return "", ErrSyntax
		}
	}
}

func (p *parser) hex4() (rune, error) {
	if len(p.in)-p.pos < 4 {
		return 0, ErrSyntax
	}
	n, err := strconv.ParseUint(string(p.in[p.pos:p.pos+4]), 16, 16)
	if err != nil {
		return 0, ErrSyntax
	}
	p.pos += 4
	return rune(n), nil
}

func (p *parser) unicodeEscape() (rune, error) {
	r, err := p.hex4()
	if err != nil {
		return 0, err
	}
	if !utf16.IsSurrogate(r) {
		return r, nil
	}
	if r >= 0xDC00 || !p.literal(`\u`) {
		return 0, ErrInvalidUTF8
	}
	low, err := p.hex4()
	if err != nil {
		return 0, err
	}
	combined := utf16.DecodeRune(r, low)
	if combined == utf8.RuneError {
		return 0, ErrInvalidUTF8
	}
	return combined, nil
}

func (p *parser) number() (*Value, error) {
	start := p.pos
	if p.in[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.in) {
		return nil, ErrSyntax
	}
	if p.in[p.pos] == '0' {
		p.pos++
	} else if !p.digits() {
		return nil, ErrSyntax
	}
	if p.pos < len(p.in) && p.in[p.pos] == '.' {
		p.pos++
		if !p.digits() {
			return nil, ErrSyntax
		}
	}
	if p.pos < len(p.in) && (p.in[p.pos] == 'e' || p.in[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.in) && (p.in[p.pos] == '+' || p.in[p.pos] == '-') {
			p.pos++
		}
		if !p.digits() {
			return nil, ErrSyntax
		}
	}
	text := string(p.in[start:p.pos])
	f, exact := parseExact(text)
	return &Value{kind: Number, num: f, text: text, exact: exact}, nil
}

func (p *parser) digits() bool {
	start := p.pos
	for p.pos < len(p.in) && p.in[p.pos] >= '0' && p.in[p.pos] <= '9' {
		p.pos++
	}
	return p.pos > start
}
