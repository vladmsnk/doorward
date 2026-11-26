package canonical

import (
	"errors"
	"testing"
)

func TestExactLookup(t *testing.T) {
	v, err := Parse([]byte(` { "Method": "x", "method" : "tools/call", "n": [1.5, 0.10000000000000001] } `))
	if err != nil {
		t.Fatal(err)
	}
	if v.Get("method").Str() != "tools/call" || v.Get("METHOD") != nil || v.Get("Method").Str() != "x" {
		t.Fatal("lookup must be exact")
	}
	if v.Exact() || !v.Get("n").Items()[0].Exact() {
		t.Fatal("exactness is per number")
	}
}

func TestParseRefuses(t *testing.T) {
	for in, want := range map[string]error{
		`{"a":1,"a":2}`: ErrDuplicateKey,
		`"\ud800"`:      ErrInvalidUTF8,
		`[1,]`:          ErrSyntax,
	} {
		if _, err := Parse([]byte(in)); !errors.Is(err, want) {
			t.Errorf("%s: got %v want %v", in, err, want)
		}
	}
}
