package canonical

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestTransformRefuses(t *testing.T) {
	deep := strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1)
	tests := []struct {
		name string
		in   string
		want error
	}{
		{"empty", ``, ErrSyntax},
		{"only spaces", `  `, ErrSyntax},
		{"byte order mark", "\ufeff{}", ErrSyntax},
		{"two values", `{} {}`, ErrSyntax},
		{"trailing text", `1x`, ErrSyntax},
		{"trailing comma in array", `[1,]`, ErrSyntax},
		{"trailing comma in object", `{"a":1,}`, ErrSyntax},
		{"missing comma", `[1 2]`, ErrSyntax},
		{"missing colon", `{"a" 1}`, ErrSyntax},
		{"unquoted name", `{a:1}`, ErrSyntax},
		{"single quotes", `{'a':1}`, ErrSyntax},
		{"unclosed array", `[1`, ErrSyntax},
		{"unclosed object", `{"a":1`, ErrSyntax},
		{"unclosed string", `"abc`, ErrSyntax},
		{"capitalized literal", `True`, ErrSyntax},
		{"NaN", `NaN`, ErrSyntax},
		{"Infinity", `-Infinity`, ErrSyntax},
		{"leading zero", `01`, ErrSyntax},
		{"plus sign", `+1`, ErrSyntax},
		{"bare minus", `-`, ErrSyntax},
		{"no digit before point", `.5`, ErrSyntax},
		{"no digit after point", `1.`, ErrSyntax},
		{"no exponent digits", `1e`, ErrSyntax},
		{"hex number", `0x10`, ErrSyntax},
		{"raw control character in string", "\"a\nb\"", ErrSyntax},
		{"unknown escape", `"\x41"`, ErrSyntax},
		{"short unicode escape", `"\u12"`, ErrSyntax},
		{"non-hex unicode escape", `"\u12g4"`, ErrSyntax},
		{"signed unicode escape", `"\u+123"`, ErrSyntax},
		{"prefixed unicode escape", `"\u0x12"`, ErrSyntax},
		{"underscore in unicode escape", `"\u1_23"`, ErrSyntax},
		{"escaped NUL letter", "\"\\\x00\"", ErrSyntax},
		{"escape at end", `"\`, ErrSyntax},
		{"surrogate then a broken escape", `"\ud83d\uZZZZ"`, ErrSyntax},

		{"invalid UTF-8 in string", "\"\xff\"", ErrInvalidUTF8},
		{"invalid UTF-8 outside string", "[1,\xc3]", ErrInvalidUTF8},
		{"UTF-8 encoded surrogate", "\"\xed\xa0\x80\"", ErrInvalidUTF8},
		{"lone high surrogate", `"\ud800"`, ErrInvalidUTF8},
		{"lone low surrogate", `"\udc00"`, ErrInvalidUTF8},
		{"high surrogate then text", `"\ud800A"`, ErrInvalidUTF8},
		{"high surrogate twice", `"\ud800\ud800"`, ErrInvalidUTF8},
		{"low then high surrogate", `"\udc00\ud800"`, ErrInvalidUTF8},
		{"lone surrogate in a name", `{"\ud800":1}`, ErrInvalidUTF8},

		{"duplicate name", `{"a":1,"a":2}`, ErrDuplicateKey},
		{"duplicate name with equal values", `{"a":1,"a":1}`, ErrDuplicateKey},
		{"duplicate name through an escape", `{"a":1,"\u0061":2}`, ErrDuplicateKey},
		{"duplicate name, not adjacent", `{"a":1,"b":2,"a":3}`, ErrDuplicateKey},
		{"duplicate name, nested", `{"x":[{"k":1,"k":2}]}`, ErrDuplicateKey},
		{"duplicate empty name", `{"":1,"":2}`, ErrDuplicateKey},

		{"more digits than a double holds", `0.10000000000000001`, ErrNumberNotExact},
		{"amount with a hidden fraction", `12500.000000000000001`, ErrNumberNotExact},
		{"integer above 2^53", `9007199254740993`, ErrNumberNotExact},
		{"account number as integer", `12345678901234567891`, ErrNumberNotExact},
		{"too large for a double", `1e400`, ErrNumberNotExact},
		{"too small for a double", `1e-400`, ErrNumberNotExact},
		{"huge exponent", `1e99999999999999999999`, ErrNumberNotExact},
		{"huge negative exponent", `1e-99999999999999999999`, ErrNumberNotExact},
		{"inexact number inside arguments", `{"amount":0.1,"iban":12345678901234567891}`, ErrNumberNotExact},

		{"too deep", deep, ErrTooDeep},
		{"too deep, objects", strings.Repeat(`{"a":`, MaxDepth+1) + `1` + strings.Repeat(`}`, MaxDepth+1), ErrTooDeep},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := Transform([]byte(tt.in))
			if !errors.Is(err, tt.want) {
				t.Fatalf("error %v, want %v", err, tt.want)
			}
			if out != nil {
				t.Errorf("output %q alongside an error", out)
			}
		})
	}
}

func TestErrorsDoNotQuoteInput(t *testing.T) {
	const secret = "s3cr3t-value"
	for _, in := range []string{
		`{"` + secret + `":1,"` + secret + `":2}`,
		`{"token":"` + secret + `",}`,
		`{"token":"` + secret + `","n":1e400}`,
		`"` + secret + `\ud800"`,
	} {
		_, err := Transform([]byte(in))
		if err == nil {
			t.Fatalf("%q was accepted", in)
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error %q quotes the input", err)
		}
	}
}

func TestTransform(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"whitespace removed", " {\t\"a\" :\n[ 1 , 2 ] ,\r\"b\": null } ", `{"a":[1,2],"b":null}`},
		{"empty containers", `{"o":{ },"a":[ ]}`, `{"a":[],"o":{}}`},
		{"literals", `[true,false,null]`, `[true,false,null]`},
		{"members sorted", `{"b":1,"a":2,"c":{"z":1,"y":2}}`, `{"a":2,"b":1,"c":{"y":2,"z":1}}`},
		{"shorter name first", `{"aa":1,"a":2,"":3}`, `{"":3,"a":2,"aa":1}`},
		{
			// RFC 8785 section 3.2.3: U+1F600 is D83D DE00 in UTF-16 and
			// sorts before U+FB33, although its code point is larger.
			"sorted by UTF-16 code units",
			`{"\u20ac":1,"\r":2,"\ufb33":3,"1":4,"\ud83d\ude00":5,"\u0080":6,"\u00f6":7}`,
			"{\"\\r\":2,\"1\":4,\"\u0080\":6,\"\u00f6\":7,\"\u20ac\":1,\"\U0001f600\":5,\"\ufb33\":3}",
		},
		{"array order kept", `[3,1,2]`, `[3,1,2]`},
		{"escapes decoded", `"\u0041\/\u00e9\ud83d\ude00"`, "\"A/\u00e9\U0001f600\""},
		{"escapes kept short", `"\"\\\b\f\n\r\t"`, `"\"\\\b\f\n\r\t"`},
		{"other control characters", `"\u0000\u001f\u007f"`, "\"\\u0000\\u001f\u007f\""},
		{"upper-case hex escape", `"\u000A\u001F"`, `"\n\u001f"`},
		{"line separator stays raw", "\"\u2028\"", "\"\u2028\""},
		{"integer forms", `[1200,1200.0,1.2e3,12E2,12e+2]`, `[1200,1200,1200,1200,1200]`},
		{"zero forms", `[0,-0,0.0,-0.0,0e99,0E-99,0e99999999999999999999]`, `[0,0,0,0,0,0,0]`},
		{"fractions", `[0.1,-0.5,4.50,2e-3,1.5e0]`, `[0.1,-0.5,4.5,0.002,1.5]`},
		{"exponent thresholds", `[1e21,1e20,1e-7,1e-6]`, `[1e+21,100000000000000000000,1e-7,0.000001]`},
		{"largest exact integer", `[9007199254740992,-9007199254740992]`, `[9007199254740992,-9007199254740992]`},
		{"leading zeros in exponent", `1e0000000000000000000002`, `100`},
		{"double limits", `[5e-324,1.7976931348623157e308]`, `[5e-324,1.7976931348623157e+308]`},
		{"nested to the limit", strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth), strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Transform([]byte(tt.in))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestSpecExample(t *testing.T) {
	const arguments = `{"invoice_id":"inv_7Q2M9X4K","amount":1200,"currency":"EUR"}`
	got, err := Transform([]byte(arguments))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"amount":1200,"currency":"EUR","invoice_id":"inv_7Q2M9X4K"}`; string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got, want := digest(got), "sha256:723353b553d1a8d86c2645fbdd52c347d7a45fd3d4d5cdd68f78857e680ccfa3"; got != want {
		t.Errorf("arguments hash %s, want %s", got, want)
	}
}

func TestSpecJournalHashes(t *testing.T) {
	data, err := os.ReadFile("../../../spec/examples/journal-v1.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("%d records, want 2", len(lines))
	}
	for i, line := range lines {
		var record map[string]json.RawMessage
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		var claimed string
		if err := json.Unmarshal(record["hash"], &claimed); err != nil {
			t.Fatal(err)
		}
		delete(record, "hash")
		body, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		canon, err := Transform(body)
		if err != nil {
			t.Fatal(err)
		}
		if got := digest(canon); got != claimed {
			t.Errorf("record %d: hash %s, want %s", i, got, claimed)
		}
	}
}

func TestFormatDoubleMatchesECMAScript(t *testing.T) {
	data, err := os.ReadFile("testdata/doubles.txt")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		bits, want, _ := strings.Cut(line, " ")
		u, err := strconv.ParseUint(bits, 16, 64)
		if err != nil {
			t.Fatal(err)
		}
		if got := formatDouble(math.Float64frombits(u)); got != want {
			t.Errorf("%s: got %s, want %s", bits, got, want)
		}
		count++
	}
	if count < 600 {
		t.Fatalf("only %d vectors read", count)
	}
}

// testdata/documents.jsonl was generated with Node.js, not with doorward:
// "out" is JSON.stringify with members sorted, the reference RFC 8785 names.
func TestDocumentsMatchECMAScript(t *testing.T) {
	data, err := os.ReadFile("testdata/documents.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for line := range strings.Lines(string(data)) {
		var doc struct{ In, Out string }
		if err := json.Unmarshal([]byte(line), &doc); err != nil {
			t.Fatal(err)
		}
		got, err := Transform([]byte(doc.In))
		if err != nil {
			t.Errorf("%s: %v", doc.In, err)
		} else if string(got) != doc.Out {
			t.Errorf("got  %s\nwant %s", got, doc.Out)
		}
		count++
	}
	if count != 300 {
		t.Fatalf("%d documents read, want 300", count)
	}
}

func TestCheck(t *testing.T) {
	accepted := []string{
		`{"amount":1200}`,
		`{"iban":12345678901234567891,"n":[0.10000000000000001,1e400,1e-400]}`,
	}
	for _, in := range accepted {
		if err := Check([]byte(in)); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
	refused := []struct {
		in   string
		want error
	}{
		{`{"a":1,"a":12345678901234567891}`, ErrDuplicateKey},
		{`{"a":12345678901234567891,}`, ErrSyntax},
		{`{"a":1e}`, ErrSyntax},
		{"{\"a\":\"\xff\",\"n\":1e400}", ErrInvalidUTF8},
		{strings.Repeat("[", MaxDepth+1) + "1e400" + strings.Repeat("]", MaxDepth+1), ErrTooDeep},
	}
	for _, tt := range refused {
		if err := Check([]byte(tt.in)); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", tt.in, err, tt.want)
		}
	}
}

func TestStringMatchesTransform(t *testing.T) {
	for _, s := range []string{"", "plain", "a\"b\\c/", "\x00\b\f\n\r\t\x1f\x7f", "\u00e9\u20ac\u2028\U0001f600"} {
		quoted, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		want, err := Transform(quoted)
		if err != nil {
			t.Fatal(err)
		}
		if got := String(s); !bytes.Equal(got, want) {
			t.Errorf("%q: got %s, want %s", s, got, want)
		}
	}
}

func TestMemberOrderDoesNotMatter(t *testing.T) {
	a, errA := Transform([]byte(`{"x":{"p":1,"q":[1,2]},"y":"s","z":0.5}`))
	b, errB := Transform([]byte(`{"z":5e-1, "y":"\u0073", "x":{"q":[1,2],"p":1.0}}`))
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	if !bytes.Equal(a, b) {
		t.Errorf("%s\n%s", a, b)
	}
}

func FuzzTransform(f *testing.F) {
	for _, seed := range []string{
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"t","arguments":{"amount":1200,"currency":"EUR"}}}`,
		`[1e21,1e-7,0.1,-0,12345678901234567891,1E400]`,
		`{"a":1,"\u0061":2}`,
		`"\ud83d\ude00\ud800"`,
		`{"\u20ac":1,"\r":2,"\ufb33":3}`,
		"\"\xff\"",
		`[[[[[[[[]]]]]]]]`,
		` true `,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		out, err := Transform(src)
		if err != nil {
			if out != nil {
				t.Fatalf("output alongside error %v", err)
			}
			return
		}
		if !json.Valid(src) {
			t.Fatalf("accepted what encoding/json refuses: %q", src)
		}
		if !json.Valid(out) {
			t.Fatalf("output is not JSON: %q", out)
		}
		again, err := Transform(out)
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("not a fixed point: %q -> %q (%v)", out, again, err)
		}
		var before, after any
		if json.Unmarshal(src, &before) != nil || json.Unmarshal(out, &after) != nil {
			t.Fatalf("encoding/json cannot decode %q or %q", src, out)
		}
		if !reflect.DeepEqual(before, after) {
			t.Fatalf("value changed: %q -> %q", src, out)
		}
	})
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
