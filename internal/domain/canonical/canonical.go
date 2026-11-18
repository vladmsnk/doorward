// Package canonical turns JSON text into the byte sequence that is hashed.
// The rules are in spec/canonical.md.
package canonical

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"unicode/utf16"
	"unicode/utf8"
)

// Error texts never include input: they may end up in a log.
var (
	ErrSyntax         = errors.New("not valid JSON")
	ErrInvalidUTF8    = errors.New("not valid UTF-8")
	ErrDuplicateKey   = errors.New("an object has two members with the same name")
	ErrNumberNotExact = errors.New("a number has no exact canonical form")
	ErrTooDeep        = errors.New("nested too deeply")
)

// MaxDepth bounds recursion on input an agent controls.
const MaxDepth = 128

// Transform returns src in RFC 8785 form.
func Transform(src []byte) ([]byte, error) {
	return transform(src, false)
}

// Check reports whether src is well-formed: it fails as Transform does,
// except that numbers need not be exact. It is for reading a message whose
// parts are hashed separately, never for hashing.
func Check(src []byte) error {
	_, err := transform(src, true)
	return err
}

func transform(src []byte, inexactNumbers bool) ([]byte, error) {
	if !utf8.Valid(src) {
		return nil, ErrInvalidUTF8
	}
	p := parser{src: src, inexactNumbers: inexactNumbers}
	p.space()
	out, err := p.value(make([]byte, 0, len(src)), 0)
	if err != nil {
		return nil, err
	}
	p.space()
	if p.pos != len(p.src) {
		return nil, p.syntax()
	}
	return out, nil
}

type parser struct {
	src            []byte
	pos            int
	inexactNumbers bool
}

func (p *parser) syntax() error {
	return fmt.Errorf("%w at byte %d", ErrSyntax, p.pos)
}

// peek returns 0 at the end of input; 0 is never valid JSON outside a
// string, so callers need no separate end check.
func (p *parser) peek() byte {
	if p.pos < len(p.src) {
		return p.src[p.pos]
	}
	return 0
}

func (p *parser) space() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) value(dst []byte, depth int) ([]byte, error) {
	switch c := p.peek(); {
	case c == '{':
		return p.object(dst, depth+1)
	case c == '[':
		return p.array(dst, depth+1)
	case c == '"':
		s, err := p.str()
		if err != nil {
			return nil, err
		}
		return appendString(dst, s), nil
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number(dst)
	default:
		return p.literal(dst)
	}
}

func (p *parser) literal(dst []byte) ([]byte, error) {
	for _, word := range []string{"true", "false", "null"} {
		if bytes.HasPrefix(p.src[p.pos:], []byte(word)) {
			p.pos += len(word)
			return append(dst, word...), nil
		}
	}
	return nil, p.syntax()
}

func (p *parser) array(dst []byte, depth int) ([]byte, error) {
	if depth > MaxDepth {
		return nil, ErrTooDeep
	}
	p.pos++
	dst = append(dst, '[')
	p.space()
	if p.peek() == ']' {
		p.pos++
		return append(dst, ']'), nil
	}
	for {
		p.space()
		var err error
		if dst, err = p.value(dst, depth); err != nil {
			return nil, err
		}
		p.space()
		switch p.peek() {
		case ',':
			p.pos++
			dst = append(dst, ',')
		case ']':
			p.pos++
			return append(dst, ']'), nil
		default:
			return nil, p.syntax()
		}
	}
}

type member struct {
	name  string
	units []uint16
	value []byte
}

func (p *parser) object(dst []byte, depth int) ([]byte, error) {
	if depth > MaxDepth {
		return nil, ErrTooDeep
	}
	p.pos++
	p.space()
	if p.peek() == '}' {
		p.pos++
		return append(dst, '{', '}'), nil
	}
	var members []member
	for {
		p.space()
		if p.peek() != '"' {
			return nil, p.syntax()
		}
		name, err := p.str()
		if err != nil {
			return nil, err
		}
		p.space()
		if p.peek() != ':' {
			return nil, p.syntax()
		}
		p.pos++
		p.space()
		value, err := p.value(nil, depth)
		if err != nil {
			return nil, err
		}
		members = append(members, member{name, utf16.Encode([]rune(name)), value})
		p.space()
		switch p.peek() {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return appendMembers(dst, members)
		default:
			return nil, p.syntax()
		}
	}
}

func appendMembers(dst []byte, members []member) ([]byte, error) {
	slices.SortFunc(members, func(a, b member) int { return slices.Compare(a.units, b.units) })
	dst = append(dst, '{')
	for i, m := range members {
		if i > 0 {
			if m.name == members[i-1].name {
				return nil, ErrDuplicateKey
			}
			dst = append(dst, ',')
		}
		dst = appendString(dst, m.name)
		dst = append(dst, ':')
		dst = append(dst, m.value...)
	}
	return append(dst, '}'), nil
}
