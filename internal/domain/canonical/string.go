package canonical

import (
	"bytes"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// str reads the string at p.pos and returns it with escapes decoded.
// Transform has already checked that the input is valid UTF-8.
func (p *parser) str() (string, error) {
	p.pos++
	var out []byte
	for p.pos < len(p.src) {
		switch c := p.src[p.pos]; {
		case c == '"':
			p.pos++
			return string(out), nil
		case c < 0x20:
			return "", p.syntax()
		case c == '\\':
			r, err := p.escape()
			if err != nil {
				return "", err
			}
			out = utf8.AppendRune(out, r)
		default:
			out = append(out, c)
			p.pos++
		}
	}
	return "", p.syntax()
}

// The characters JSON writes as a backslash and one letter, and the letters.
const (
	shortEscaped = "\b\f\n\r\t"
	shortLetters = "bfnrt"
)

func (p *parser) escape() (rune, error) {
	p.pos++
	c := p.peek()
	p.pos++
	switch c {
	case '"', '\\', '/':
		return rune(c), nil
	case 'u':
		return p.unicodeEscape()
	}
	if i := strings.IndexByte(shortLetters, c); i >= 0 {
		return rune(shortEscaped[i]), nil
	}
	p.pos--
	return 0, p.syntax()
}

// unicodeEscape reads the four hex digits after \u, and the second half of
// a surrogate pair when the first half calls for one.
func (p *parser) unicodeEscape() (rune, error) {
	r, err := p.hex4()
	if err != nil {
		return 0, err
	}
	if !utf16.IsSurrogate(r) {
		return r, nil
	}
	if !bytes.HasPrefix(p.src[p.pos:], []byte(`\u`)) {
		return 0, ErrInvalidUTF8
	}
	p.pos += 2
	low, err := p.hex4()
	if err != nil {
		return 0, err
	}
	// DecodeRune returns U+FFFD unless r is a high and low a low surrogate.
	if full := utf16.DecodeRune(r, low); full != utf8.RuneError {
		return full, nil
	}
	return 0, ErrInvalidUTF8
}

func (p *parser) hex4() (rune, error) {
	if p.pos+4 > len(p.src) {
		return 0, p.syntax()
	}
	// Base 16 with a bit size takes hex digits only: no sign, no prefix.
	u, err := strconv.ParseUint(string(p.src[p.pos:p.pos+4]), 16, 16)
	if err != nil {
		return 0, p.syntax()
	}
	p.pos += 4
	return rune(u), nil
}

const hexDigits = "0123456789abcdef"

// String returns s as a canonical JSON string. s must be valid UTF-8.
func String(s string) []byte {
	return appendString(nil, s)
}

func appendString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		short := strings.IndexByte(shortEscaped, c)
		switch {
		case c == '"' || c == '\\':
			dst = append(dst, '\\', c)
		case c >= 0x20:
			dst = append(dst, c)
		case short >= 0:
			dst = append(dst, '\\', shortLetters[short])
		default:
			dst = append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
		}
	}
	return append(dst, '"')
}
