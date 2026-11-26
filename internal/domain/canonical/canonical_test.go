package canonical

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRFC8785Vectors(t *testing.T) {
	files, err := filepath.Glob("testdata/rfc8785-input/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no vectors: %v", err)
	}
	for _, in := range files {
		t.Run(filepath.Base(in), func(t *testing.T) {
			src, _ := os.ReadFile(in)
			want, _ := os.ReadFile(filepath.Join("testdata/rfc8785-output", filepath.Base(in)))
			v, err := Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			got, err := EncodeLossy(v)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, bytes.TrimRight(want, "\n")) {
				t.Fatalf("got  %s\nwant %s", got, want)
			}
		})
	}
}

func TestRFCValuesFileIsRefusedAsNotExact(t *testing.T) {
	src, _ := os.ReadFile("testdata/rfc8785-input/values.json")
	if _, err := Transform(src); !errors.Is(err, ErrNumberNotExact) {
		t.Fatalf("333333333.33333329 should not be exact, got %v", err)
	}
}

func TestRefused(t *testing.T) {
	cases := []struct {
		in   string
		want error
	}{
		{`{"a":1,}`, ErrSyntax},
		{`[1,]`, ErrSyntax},
		{`01`, ErrSyntax},
		{`NaN`, ErrSyntax},
		{`1.`, ErrSyntax},
		{`.5`, ErrSyntax},
		{`-`, ErrSyntax},
		{`1e`, ErrSyntax},
		{"\"a\x01\"", ErrSyntax},
		{`{"a":1} x`, ErrSyntax},
		{"\xef\xbb\xbf{}", ErrSyntax},
		{`{'a':1}`, ErrSyntax},
		{`"\x"`, ErrSyntax},
		{``, ErrSyntax},
		{"\"\xff\"", ErrInvalidUTF8},
		{`"\ud800"`, ErrInvalidUTF8},
		{`"\udc00"`, ErrInvalidUTF8},
		{`"\ud800A"`, ErrInvalidUTF8},
		{`{"a":1,"a":2}`, ErrDuplicateKey},
		{`{"a":1,"a":2}`, ErrDuplicateKey},
		{`[{"x":{"k":1,"k":1}}]`, ErrDuplicateKey},
		{`0.10000000000000001`, ErrNumberNotExact},
		{`9007199254740993`, ErrNumberNotExact},
		{`12500.000000000000001`, ErrNumberNotExact},
		{`1e400`, ErrNumberNotExact},
		{`1e-400`, ErrNumberNotExact},
		{`1e9999999999`, ErrNumberNotExact},
		{strings.Repeat("[", 130) + strings.Repeat("]", 130), ErrTooDeep},
	}
	for _, c := range cases {
		_, err := Transform([]byte(c.in))
		if !errors.Is(err, c.want) {
			t.Errorf("%q: got %v want %v", c.in, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), c.in) && c.in != "" {
			t.Errorf("%q: error text holds the input", c.in)
		}
	}
}

func TestExactForms(t *testing.T) {
	cases := map[string]string{
		`1200`: `1200`, `1200.0`: `1200`, `1.2e3`: `1200`, `12E2`: `1200`,
		`0.1`: `0.1`, `-0`: `0`, `0.0`: `0`, `0e99`: `0`, `0e99999999999`: `0`,
		`1e21`: `1e+21`, `1e-7`: `1e-7`, `-1.5`: `-1.5`, `100e-2`: `1`,
	}
	for in, want := range cases {
		got, err := Transform([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("%s: got %s %v want %s", in, got, err, want)
		}
	}
}

func TestStringsAndOrder(t *testing.T) {
	in := `{"b":"é€\n\u001f/","a":[true,false,null],"😀":1,"דּ":2}`
	want := "{\"a\":[true,false,null],\"b\":\"é€\\n\\u001f/\",\"😀\":1,\"\ufb33\":2}"
	got, err := Transform([]byte(in))
	if err != nil || string(got) != want {
		t.Fatalf("got %s %v\nwant %s", got, err, want)
	}
}

func TestIdempotent(t *testing.T) {
	once, err := Transform([]byte(` { "b" : [ 1.0, "x" ], "a" : null } `))
	if err != nil {
		t.Fatal(err)
	}
	twice, _ := Transform(once)
	if !bytes.Equal(once, twice) || string(once) != `{"a":null,"b":[1,"x"]}` {
		t.Fatalf("got %s then %s", once, twice)
	}
}

func FuzzTransform(f *testing.F) {
	for _, s := range []string{`{}`, `[1,2.5,"x"]`, `{"a":{"b":null}}`, `"é"`, `1e21`, `{"a":1,"a":2}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		out, err := Transform(in)
		if err != nil {
			return
		}
		if !json.Valid(in) {
			t.Fatalf("accepted invalid JSON %q", in)
		}
		again, err := Transform(out)
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("not idempotent: %q", out)
		}
		var a, b any
		if json.Unmarshal(in, &a) != nil || json.Unmarshal(out, &b) != nil || !reflect.DeepEqual(a, b) {
			t.Fatalf("value changed: %q -> %q", in, out)
		}
	})
}
