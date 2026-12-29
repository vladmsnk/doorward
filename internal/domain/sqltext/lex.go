package sqltext

import "strings"

const maxName = 63

type kind uint8

const (
	word kind = iota + 1
	quoted
	literal
	symbol
)

// token holds a word in lower case, as PostgreSQL folds it, and the name
// inside a quoted identifier as it is.
type token struct {
	kind kind
	text string
}

func (t token) is(word_ string) bool { return t.kind == word && t.text == word_ }
func (t token) sign(s string) bool   { return t.kind == symbol && t.text == s }
func (t token) name() bool           { return t.kind == word || t.kind == quoted }

func letter(c byte) bool { return c == '_' || (c|0x20 >= 'a' && c|0x20 <= 'z') }
func digit(c byte) bool  { return c >= '0' && c <= '9' }

// lex refuses comments, dollar quotes, backslashes, prefixed strings and
// anything outside ASCII beyond quotes: servers settings and versions
// differ in how they read them.
func lex(s string) ([]token, error) {
	var out []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case letter(c):
			j := i
			for j < len(s) && (letter(s[j]) || digit(s[j])) {
				j++
			}
			// PostgreSQL cuts longer names off.
			if j-i > maxName || j < len(s) && (s[j] == '\'' || s[j] == '"' || s[j] == '&' || s[j] == '$') {
				return nil, ErrNotRead
			}
			out = append(out, token{word, strings.ToLower(s[i:j])})
			i = j
		case digit(c):
			j := i
			for j < len(s) && (digit(s[j]) || s[j] == '.') {
				j++
			}
			if j < len(s) && (letter(s[j]) || s[j] == '$') {
				return nil, ErrNotRead
			}
			out = append(out, token{literal, s[i:j]})
			i = j
		case c == '\'' || c == '"':
			text, next, ok := quote(s, i)
			if !ok || (c == '"' && len(text) > maxName) {
				return nil, ErrNotRead
			}
			k := literal
			if c == '"' {
				k = quoted
			}
			out = append(out, token{k, text})
			i = next
		case strings.HasPrefix(s[i:], "--") || strings.HasPrefix(s[i:], "/*"):
			return nil, ErrNotRead
		case strings.IndexByte("(),.;*[]=<>!+-/%|:~^", c) >= 0:
			out = append(out, token{symbol, string(c)})
			i++
		default:
			return nil, ErrNotRead
		}
	}
	return out, nil
}

func quote(s string, i int) (text string, next int, ok bool) {
	q := s[i]
	var b strings.Builder
	for i++; i < len(s); i++ {
		switch {
		case s[i] == '\\' || s[i] == 0:
			return "", 0, false
		case s[i] != q:
			b.WriteByte(s[i])
		case i+1 < len(s) && s[i+1] == q:
			b.WriteByte(q)
			i++
		default:
			return b.String(), i + 1, true
		}
	}
	return "", 0, false
}
