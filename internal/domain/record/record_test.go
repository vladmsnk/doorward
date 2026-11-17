package record

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

const (
	exampleBody      = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"create_payment_draft","arguments":{"invoice_id":"inv_7Q2M9X4K","amount":1200,"currency":"EUR"}}}`
	exampleArguments = `{"invoice_id":"inv_7Q2M9X4K","amount":1200,"currency":"EUR"}`
)

func at(text string) Timestamp {
	t, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		panic(err)
	}
	return Timestamp(t)
}

// The two records of spec/record.md, built as doorward would build them.
func exampleRecords(t *testing.T) (*Decision, *Outcome) {
	t.Helper()
	argsDigest, err := ArgumentsDigest([]byte(exampleArguments))
	if err != nil {
		t.Fatal(err)
	}
	op, err := LogicalOpID("invoices", "create_payment_draft", []byte(exampleArguments))
	if err != nil {
		t.Fatal(err)
	}
	latency := int64(41)
	decision := &Decision{
		Header:      Header{TS: at("2026-11-10T09:15:02.118Z")},
		Mode:        ModeObserve,
		AttemptID:   "att_01jcb2m6q8zk4t9v3w5x7y8z9a",
		LogicalOpID: op,
		Actor:       Actor{Agent: "invoice-assistant", Principal: "svc-invoice-assistant", OnBehalfOf: "alice@example.test", Grade: GradeAsserted},
		Target:      Target{Server: "invoices", Tool: "create_payment_draft", OperationTier: TierUnreviewed},
		Request:     Request{Parse: ParseOK, Method: "tools/call", BodySHA256: DigestOf([]byte(exampleBody))},
		Args: &Args{
			RedactedView:      RawJSON(`{"amount":"number","currency":"string","invoice_id":"string"}`),
			SHA256OfCanonical: argsDigest,
		},
		WouldDecision:    Verdict{Effect: EffectNotEvaluated},
		EnforcedDecision: Verdict{Effect: EffectAllow},
		Correlation:      &Correlation{Traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
	}
	outcome := &Outcome{
		Header:    Header{TS: at("2026-11-10T09:15:02.164Z")},
		AttemptID: decision.AttemptID,
		Forwarded: true,
		Result:    Result{Status: StatusOK, LatencyMS: &latency},
	}
	return decision, outcome
}

func specJournal(t *testing.T) [][]byte {
	t.Helper()
	data, err := os.ReadFile("../../../spec/examples/journal-v1.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("%d lines, want 2", len(lines))
	}
	return lines
}

func TestSealReproducesTheSpecExample(t *testing.T) {
	want := specJournal(t)
	decision, outcome := exampleRecords(t)

	first, err := Seal(decision, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, want[0]) {
		t.Errorf("decision\ngot  %s\nwant %s", first, want[0])
	}
	second, err := Seal(outcome, &Link{Seq: decision.Seq, Hash: decision.Hash})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(second, want[1]) {
		t.Errorf("outcome\ngot  %s\nwant %s", second, want[1])
	}
}

func TestSealOwnsTheChainMembers(t *testing.T) {
	decision, _ := exampleRecords(t)
	want, err := Seal(decision, nil)
	if err != nil {
		t.Fatal(err)
	}
	decision.Header = Header{TS: decision.TS, SchemaVersion: "9.9", Kind: KindGap, Seq: 77, PrevHash: "sha256:forged", Hash: "sha256:forged"}
	got, err := Seal(decision, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("a caller's header values reached the record\ngot  %s\nwant %s", got, want)
	}
}

func TestSealRefuses(t *testing.T) {
	decision, _ := exampleRecords(t)
	tests := []struct {
		name string
		view RawJSON
		want error
	}{
		{"no redacted view", nil, nil},
		{"redacted view that is not JSON", RawJSON(`{"amount":`), nil},
		{"redacted view with a duplicate member", RawJSON(`{"a":"string","a":"number"}`), canonical.ErrDuplicateKey},
		{"redacted view with an inexact number", RawJSON(`{"a":12345678901234567891}`), canonical.ErrNumberNotExact},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision.Args.RedactedView = tt.view
			line, err := Seal(decision, nil)
			if err == nil {
				t.Fatalf("sealed: %s", line)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("error %v, want %v", err, tt.want)
			}
		})
	}
}

func TestTimestampHasOneText(t *testing.T) {
	zone := time.FixedZone("", 2*60*60)
	tests := []struct {
		in   time.Time
		want string
	}{
		{time.Date(2026, 11, 10, 9, 15, 2, 118_000_000, time.UTC), `"2026-11-10T09:15:02.118Z"`},
		{time.Date(2026, 11, 10, 11, 15, 2, 118_000_000, zone), `"2026-11-10T09:15:02.118Z"`},
		{time.Date(2026, 11, 10, 9, 15, 2, 0, time.UTC), `"2026-11-10T09:15:02.000Z"`},
		{time.Date(2026, 11, 10, 9, 15, 2, 118_999_999, time.UTC), `"2026-11-10T09:15:02.118Z"`},
	}
	for _, tt := range tests {
		got, err := Timestamp(tt.in).MarshalJSON()
		if err != nil || string(got) != tt.want {
			t.Errorf("%v: got %s (%v), want %s", tt.in, got, err, tt.want)
		}
	}
}

func TestTimestampReadsOnlyItsOwnText(t *testing.T) {
	var ts Timestamp
	if err := json.Unmarshal([]byte(`"2026-11-10T09:15:02.118Z"`), &ts); err != nil || !time.Time(ts).Equal(time.Date(2026, 11, 10, 9, 15, 2, 118_000_000, time.UTC)) {
		t.Fatalf("%v, %v", time.Time(ts), err)
	}
	for _, text := range []string{`"2026-11-10T09:15:02Z"`, `"2026-11-10T09:15:02.118+02:00"`, `"2026-11-10T09:15:02.1180Z"`, `"2026-11-10 09:15:02.118Z"`, `1794215702`, `null`, `""`} {
		if err := json.Unmarshal([]byte(text), &ts); err == nil {
			t.Errorf("%s was accepted", text)
		}
	}
}

// What is read back from a journal line seals to the same line.
func TestDecodedRecordsSealToTheSameLine(t *testing.T) {
	lines := specJournal(t)
	var decision Decision
	var outcome Outcome
	if err := json.Unmarshal(lines[0], &decision); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(lines[1], &outcome); err != nil {
		t.Fatal(err)
	}
	first, err := Seal(&decision, nil)
	if err != nil || !bytes.Equal(first, lines[0]) {
		t.Errorf("decision (%v)\ngot  %s\nwant %s", err, first, lines[0])
	}
	second, err := Seal(&outcome, &Link{Seq: 0, Hash: decision.Hash})
	if err != nil || !bytes.Equal(second, lines[1]) {
		t.Errorf("outcome (%v)\ngot  %s\nwant %s", err, second, lines[1])
	}
}

func TestDigestsOfTheSpecExample(t *testing.T) {
	if got, want := DigestOf([]byte(exampleBody)), Digest("sha256:b49bad34e478ee722d640414df5b5a5c588dfe5750b092c8a37bb480d3dd4179"); got != want {
		t.Errorf("body: %s, want %s", got, want)
	}
	got, err := ArgumentsDigest([]byte(exampleArguments))
	if want := Digest("sha256:723353b553d1a8d86c2645fbdd52c347d7a45fd3d4d5cdd68f78857e680ccfa3"); err != nil || got != want {
		t.Errorf("arguments: %s (%v), want %s", got, err, want)
	}
	got, err = LogicalOpID("invoices", "create_payment_draft", []byte(exampleArguments))
	if want := Digest("sha256:d9a60267aa9b8c5f1cf90542c6b50e9ff7905133e1ba092862d50efb7c353e3b"); err != nil || got != want {
		t.Errorf("logical operation: %s (%v), want %s", got, err, want)
	}
}

func TestLogicalOpID(t *testing.T) {
	base, err := LogicalOpID("invoices", "pay", []byte(`{"amount":1200,"iban":"DE02"}`))
	if err != nil {
		t.Fatal(err)
	}
	same := []struct {
		name, server, tool, arguments string
	}{
		{"other member order", "invoices", "pay", `{"iban":"DE02","amount":1200}`},
		{"other spacing and number form", "invoices", "pay", ` { "amount" : 1.2e3 , "iban" : "DE02" } `},
		{"escaped text", "invoices", "pay", `{"amount":1200,"\u0069ban":"\u0044E02"}`},
	}
	for _, tt := range same {
		got, err := LogicalOpID(tt.server, tt.tool, []byte(tt.arguments))
		if err != nil || got != base {
			t.Errorf("%s: %s (%v), want %s", tt.name, got, err, base)
		}
	}
	different := []struct {
		name, server, tool, arguments string
	}{
		{"other amount", "invoices", "pay", `{"amount":1201,"iban":"DE02"}`},
		{"other recipient", "invoices", "pay", `{"amount":1200,"iban":"DE03"}`},
		{"other tool", "invoices", "refund", `{"amount":1200,"iban":"DE02"}`},
		{"other server", "crm", "pay", `{"amount":1200,"iban":"DE02"}`},
		{"number as text", "invoices", "pay", `{"amount":"1200","iban":"DE02"}`},
		{"extra argument", "invoices", "pay", `{"amount":1200,"iban":"DE02","note":""}`},
		{"tool name moved into the server name", "invoices\",\"tool\":\"pay", "", `{"amount":1200,"iban":"DE02"}`},
	}
	for _, tt := range different {
		got, err := LogicalOpID(tt.server, tt.tool, []byte(tt.arguments))
		if err != nil || got == base {
			t.Errorf("%s: %s (%v) must differ from %s", tt.name, got, err, base)
		}
	}

	none, errNone := LogicalOpID("invoices", "list", nil)
	empty, errEmpty := LogicalOpID("invoices", "list", []byte(`{}`))
	if errNone != nil || errEmpty != nil || none != empty {
		t.Errorf("no arguments %s (%v) and {} %s (%v) must be one operation", none, errNone, empty, errEmpty)
	}
}

// LogicalOpID writes its object by hand; it must be what the encoder
// would have written.
func TestLogicalOpIDIsCanonical(t *testing.T) {
	names := []string{"invoices", "", "a\"b\\c", "\x00\n\x1f", "l\u00ednea", "\U0001f600", "<&>"}
	for _, server := range names {
		for _, tool := range names {
			naive := fmt.Appendf(nil, `{"tool":%q,"server":%q,"arguments":%s}`, "", "", exampleArguments)
			naive = bytes.Replace(naive, []byte(`"tool":""`), append([]byte(`"tool":`), canonical.String(tool)...), 1)
			naive = bytes.Replace(naive, []byte(`"server":""`), append([]byte(`"server":`), canonical.String(server)...), 1)
			canon, err := canonical.Transform(naive)
			if err != nil {
				t.Fatal(err)
			}
			got, err := LogicalOpID(server, tool, []byte(exampleArguments))
			if err != nil || got != DigestOf(canon) {
				t.Errorf("server %q, tool %q: %s (%v), want %s", server, tool, got, err, DigestOf(canon))
			}
		}
	}
}

// Arguments the encoder accepts always get both hashes or neither.
func TestArgumentsAtTheDepthLimit(t *testing.T) {
	deepest := strings.Repeat("[", canonical.MaxDepth) + strings.Repeat("]", canonical.MaxDepth)
	if _, err := ArgumentsDigest([]byte(deepest)); err != nil {
		t.Fatal(err)
	}
	if _, err := LogicalOpID("s", "t", []byte(deepest)); err != nil {
		t.Errorf("arguments with a hash have no operation ID: %v", err)
	}
	tooDeep := "[" + deepest + "]"
	_, errArgs := ArgumentsDigest([]byte(tooDeep))
	_, errOp := LogicalOpID("s", "t", []byte(tooDeep))
	if !errors.Is(errArgs, canonical.ErrTooDeep) || !errors.Is(errOp, canonical.ErrTooDeep) {
		t.Errorf("errors %v and %v, want %v twice", errArgs, errOp, canonical.ErrTooDeep)
	}
}

func TestDigestsRefuse(t *testing.T) {
	tests := []struct {
		name, server, tool, arguments string
		want                          error
	}{
		{"inexact number", "s", "t", `{"iban":12345678901234567891}`, canonical.ErrNumberNotExact},
		{"duplicate member", "s", "t", `{"amount":1,"amount":2}`, canonical.ErrDuplicateKey},
		{"not JSON", "s", "t", `{"amount":`, canonical.ErrSyntax},
		{"arguments that close the object early", "s", "t", `{},"tool":"other"`, canonical.ErrSyntax},
		{"invalid UTF-8 in arguments", "s", "t", "{\"a\":\"\xff\"}", canonical.ErrInvalidUTF8},
		{"invalid UTF-8 in the tool name", "s", "t\xff", `{}`, ErrInvalidText},
		{"invalid UTF-8 in the server name", "s\xff", "t", `{}`, ErrInvalidText},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := LogicalOpID(tt.server, tt.tool, []byte(tt.arguments))
			if !errors.Is(err, tt.want) || got != "" {
				t.Errorf("LogicalOpID: %q, %v; want %v", got, err, tt.want)
			}
			if errors.Is(tt.want, ErrInvalidText) {
				return
			}
			got, err = ArgumentsDigest([]byte(tt.arguments))
			if !errors.Is(err, tt.want) || got != "" {
				t.Errorf("ArgumentsDigest: %q, %v; want %v", got, err, tt.want)
			}
		})
	}
}

func TestDigestValid(t *testing.T) {
	good := DigestOf(nil)
	for _, d := range []Digest{good, ZeroDigest} {
		if !d.valid() {
			t.Errorf("%q must be valid", d)
		}
	}
	for _, d := range []Digest{
		"", "sha256:", good[:len(good)-1], good + "0",
		Digest(strings.ToUpper(string(good))),
		Digest("sha256:" + strings.ToUpper(string(good[7:]))),
		"sha512:" + good[7:], good[7:],
		Digest("sha256:" + strings.Repeat("g", 64)),
	} {
		if d.valid() {
			t.Errorf("%q must not be valid", d)
		}
	}
}
