package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

func TestView(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"scalars", `{"amount":1200,"iban":"DE02","note":null,"urgent":true}`, `{"amount":"number","iban":"string","note":"null","urgent":"boolean"}`},
		{"nested object", `{"payee":{"name":"Ada","country":"DE"}}`, `{"payee":{"country":"string","name":"string"}}`},
		{"array of one type", `{"ids":[7,8,9]}`, `{"ids":["number"]}`},
		{"array of shapes", `{"lines":[{"sku":"a"},{"sku":"b","qty":2},{"sku":"c"}]}`, `{"lines":[{"sku":"string"},{"qty":"number","sku":"string"}]}`},
		{"mixed array keeps first-seen order", `["x",1,"y",true,2]`, `["string","number","boolean"]`},
		{"nested arrays", `[[1,2],[3],["a"]]`, `[["number"],["string"]]`},
		{"empty array", `{"tags":[]}`, `{"tags":[]}`},
		{"empty object", `{}`, `{}`},
		{"no arguments", ``, `{}`},
		{"a bare string", `"secret"`, `"string"`},
		{"a number that is not exact", `{"iban":12345678901234567891}`, `{"iban":"number"}`},
		{"a number beyond float64", `{"n":1e400}`, `{"n":"number"}`},
		{"a value that looks like a type name", `{"kind":"number"}`, `{"kind":"string"}`},
		{"spacing and escapes", " { \"a\" : \"\\u0041\" } ", `{"a":"string"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := View([]byte(tt.in))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestViewRefuses(t *testing.T) {
	for name, in := range map[string]string{
		"not JSON":             `{"amount":`,
		"two values":           `{} {}`,
		"text after the value": `{"a":1}x`,
		"invalid UTF-8":        "{\"a\":\"\xff\"}",
		"only spaces":          `   `,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := View([]byte(in))
			if !errors.Is(err, ErrNotJSON) || got != nil {
				t.Errorf("got %q, %v; want %v", got, err, ErrNotJSON)
			}
		})
	}
}

func TestViewDoesNotDependOnMemberOrder(t *testing.T) {
	a, errA := View([]byte(`{"amount":1,"payee":{"name":"x","iban":"y"}}`))
	b, errB := View([]byte(`{"payee":{"iban":"q","name":"w"},"amount":99.5}`))
	if errA != nil || errB != nil || !bytes.Equal(a, b) {
		t.Errorf("%s (%v)\n%s (%v)", a, errA, b, errB)
	}
}

// No personal or business value reaches the journal line (I-11).
func TestNoArgumentValueReachesTheRecord(t *testing.T) {
	values := []string{"alice.martin@example.test", "DE02120300000000202051", "Rue de la Loi 16", "4929000000006", "13370", "1987-03-14", "Acme GmbH"}
	arguments := []byte(`{
		"customer":{"email":"alice.martin@example.test","born":"1987-03-14","address":["Rue de la Loi 16"]},
		"payment":{"iban":"DE02120300000000202051","card":4929000000006,"amount":13370},
		"payee":"Acme GmbH"}`)

	view, err := View(arguments)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := record.ArgumentsDigest(arguments)
	if err != nil {
		t.Fatal(err)
	}
	decision := &record.Decision{
		Header:           record.Header{TS: record.Timestamp(time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC))},
		Mode:             record.ModeObserve,
		AttemptID:        "att_1",
		Actor:            record.Actor{Grade: record.GradeAsserted},
		Target:           record.Target{Server: "invoices", Tool: "pay", OperationTier: record.TierUnreviewed},
		Request:          record.Request{Parse: record.ParseOK, Method: "tools/call", BodySHA256: record.DigestOf(arguments)},
		Args:             &record.Args{RedactedView: view, SHA256OfCanonical: digest},
		WouldDecision:    record.Verdict{Effect: record.EffectNotEvaluated},
		EnforcedDecision: record.Verdict{Effect: record.EffectAllow},
	}
	line, err := record.Seal(decision, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range values {
		if bytes.Contains(line, []byte(value)) {
			t.Errorf("the record holds %q: %s", value, line)
		}
	}
	for _, name := range []string{"email", "iban", "card", "amount"} {
		if !bytes.Contains(line, []byte(`"`+name+`"`)) {
			t.Errorf("the record lost the member name %q", name)
		}
	}
}

func FuzzView(f *testing.F) {
	for _, seed := range []string{`{"a":[1,"x",{"b":null}],"c":true}`, `[[],[[]],{}]`, `"s"`, `{"a":1e999}`, `{`, ""} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, arguments []byte) {
		view, err := View(arguments)
		if err != nil {
			return
		}
		if again, err := canonical.Transform(view); err != nil || !bytes.Equal(again, view) {
			t.Fatalf("the view is not canonical: %q (%v)", view, err)
		}
		var decoded any
		if err := json.Unmarshal(view, &decoded); err != nil {
			t.Fatal(err)
		}
		if leaf := foreignLeaf(decoded); leaf != "" {
			t.Fatalf("the view of %q holds the value %q", arguments, leaf)
		}
	})
}

// foreignLeaf returns a value in a view that is not a type name.
func foreignLeaf(view any) string {
	switch v := view.(type) {
	case map[string]any:
		for _, member := range v {
			if leaf := foreignLeaf(member); leaf != "" {
				return leaf
			}
		}
	case []any:
		for _, element := range v {
			if leaf := foreignLeaf(element); leaf != "" {
				return leaf
			}
		}
	case string:
		if !strings.Contains(" string number boolean null ", " "+v+" ") {
			return v
		}
	default:
		return "a value that is not text"
	}
	return ""
}
