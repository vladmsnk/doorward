package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// This file is a second, independent implementation of RFC 8785. It
// shares no code with doorward on purpose (spec/verifier.md).

type node struct {
	obj  [][2]any // name, value pairs in input order
	arr  []any
	kind byte // 'o', 'a', 's', 'n', 'b', 'z'
	s    string
	b    bool
}

var errDuplicate = errors.New("duplicate member")

func parse(line []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	v, err := value(dec)
	if err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data")
	}
	if _, err := dec.Token(); err == nil {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

func value(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		if t == '{' {
			n := &node{kind: 'o'}
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return nil, err
				}
				name := k.(string)
				if seen[name] {
					return nil, errDuplicate
				}
				seen[name] = true
				v, err := value(dec)
				if err != nil {
					return nil, err
				}
				n.obj = append(n.obj, [2]any{name, v})
			}
			_, err := dec.Token()
			return n, err
		}
		n := &node{kind: 'a'}
		for dec.More() {
			v, err := value(dec)
			if err != nil {
				return nil, err
			}
			n.arr = append(n.arr, v)
		}
		_, err := dec.Token()
		return n, err
	case string:
		return &node{kind: 's', s: t}, nil
	case json.Number:
		return &node{kind: 'n', s: string(t)}, nil
	case bool:
		return &node{kind: 'b', b: t}, nil
	}
	return &node{kind: 'z'}, nil
}

func encode(buf *bytes.Buffer, v any) error {
	n := v.(*node)
	switch n.kind {
	case 'z':
		buf.WriteString("null")
	case 'b':
		buf.WriteString(strconv.FormatBool(n.b))
	case 's':
		quote(buf, n.s)
	case 'n':
		f, err := strconv.ParseFloat(n.s, 64)
		if err != nil || math.IsInf(f, 0) {
			return fmt.Errorf("number %s", n.s)
		}
		buf.WriteString(es6(f))
	case 'a':
		buf.WriteByte('[')
		for i, it := range n.arr {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encode(buf, it); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case 'o':
		members := append([][2]any(nil), n.obj...)
		sort.Slice(members, func(i, j int) bool {
			a, b := utf16.Encode([]rune(members[i][0].(string))), utf16.Encode([]rune(members[j][0].(string)))
			for k := 0; k < len(a) && k < len(b); k++ {
				if a[k] != b[k] {
					return a[k] < b[k]
				}
			}
			return len(a) < len(b)
		})
		buf.WriteByte('{')
		for i, m := range members {
			if i > 0 {
				buf.WriteByte(',')
			}
			quote(buf, m[0].(string))
			buf.WriteByte(':')
			if err := encode(buf, m[1]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	}
	return nil
}

func quote(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			buf.WriteString(`\"`)
		case r == '\\':
			buf.WriteString(`\\`)
		case r == '\b':
			buf.WriteString(`\b`)
		case r == '\f':
			buf.WriteString(`\f`)
		case r == '\n':
			buf.WriteString(`\n`)
		case r == '\r':
			buf.WriteString(`\r`)
		case r == '\t':
			buf.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(buf, `\u%04x`, r)
		default:
			buf.WriteRune(r)
		}
	}
	buf.WriteByte('"')
}

// get returns the member named exactly name, or nil. Records are read
// only through it, never through encoding/json's case-insensitive
// matching, so a member differing in case cannot stand in for another.
func (n *node) get(name string) *node {
	if n == nil || n.kind != 'o' {
		return nil
	}
	for _, m := range n.obj {
		if m[0].(string) == name {
			return m[1].(*node)
		}
	}
	return nil
}

func (n *node) str() (string, bool) {
	if n == nil || n.kind != 's' {
		return "", false
	}
	return n.s, true
}

func (n *node) text() string {
	s, _ := n.str()
	return s
}

// int is the integer value of a number node, or 0.
func (n *node) int() int64 {
	if n == nil || n.kind != 'n' {
		return 0
	}
	i, _ := strconv.ParseInt(n.s, 10, 64)
	return i
}

func (n *node) isTrue() bool { return n != nil && n.kind == 'b' && n.b }

func (n *node) items() []*node {
	if n == nil || n.kind != 'a' {
		return nil
	}
	out := make([]*node, len(n.arr))
	for i, v := range n.arr {
		out[i] = v.(*node)
	}
	return out
}

// names lists an object's member names.
func (n *node) names() []string {
	var out []string
	for _, m := range n.obj {
		out = append(out, m[0].(string))
	}
	return out
}

// es6 prints a double as ECMAScript's Number.prototype.toString does.
func es6(f float64) string {
	if f == 0 {
		return "0"
	}
	if f < 0 {
		return "-" + es6(-f)
	}
	digits, expText, _ := strings.Cut(strconv.FormatFloat(f, 'e', -1, 64), "e")
	digits = strings.Replace(digits, ".", "", 1)
	e, _ := strconv.Atoi(expText)
	k, n := len(digits), e+1
	switch {
	case k <= n && n <= 21:
		return digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return "0." + strings.Repeat("0", -n) + digits
	}
	s := digits[:1]
	if k > 1 {
		s += "." + digits[1:]
	}
	if n-1 >= 0 {
		return s + "e+" + strconv.Itoa(n-1)
	}
	return s + "e-" + strconv.Itoa(1-n)
}

// canonical returns the RFC 8785 form of a JSON text, with one member
// left out when skip is not empty.
func canonical(line []byte, skip string) ([]byte, error) {
	v, err := parse(line)
	if err != nil {
		return nil, err
	}
	if skip != "" {
		n := v.(*node)
		if n.kind != 'o' {
			return nil, errors.New("not an object")
		}
		kept := n.obj[:0:0]
		for _, m := range n.obj {
			if m[0].(string) != skip {
				kept = append(kept, m)
			}
		}
		v = &node{kind: 'o', obj: kept}
	}
	var buf bytes.Buffer
	err = encode(&buf, v)
	return buf.Bytes(), err
}
