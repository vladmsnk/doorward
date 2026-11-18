package observe

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

// memoryJournal seals records as a real journal does and keeps the lines.
type memoryJournal struct {
	lines [][]byte
	head  *record.Link
	fail  error
}

func (j *memoryJournal) Append(_ context.Context, r record.Record) error {
	if j.fail != nil {
		return j.fail
	}
	line, err := record.Seal(r, j.head)
	if err != nil {
		return err
	}
	head := record.LinkOf(r)
	j.head, j.lines = &head, append(j.lines, line)
	return nil
}

func service(j *memoryJournal) *Service {
	n := 0
	return &Service{
		Server:    "invoices",
		Journal:   j,
		Now:       func() time.Time { return time.Date(2026, 11, 10, 9, 15, 2, 118_000_000, time.UTC) },
		AttemptID: func() string { n++; return fmt.Sprintf("att_%d", n) },
	}
}

// recorded runs one call and returns its journal line decoded, or nil.
func recorded(t *testing.T, call Call) map[string]any {
	t.Helper()
	j := &memoryJournal{}
	id, err := service(j).Record(context.Background(), call)
	if err != nil {
		t.Fatal(err)
	}
	if len(j.lines) == 0 {
		if id != "" {
			t.Fatalf("attempt %q without a record", id)
		}
		return nil
	}
	var line map[string]any
	if err := json.Unmarshal(j.lines[0], &line); err != nil {
		t.Fatal(err)
	}
	if line["attempt_id"] != id || id == "" {
		t.Fatalf("returned attempt %q, recorded %v", id, line["attempt_id"])
	}
	return line
}

func member(line map[string]any, path string) any {
	var value any = line
	for _, name := range strings.Split(path, ".") {
		object, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = object[name]
	}
	return value
}

const toolCall = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"create_payment_draft","arguments":{"invoice_id":"inv_7Q2M9X4K","amount":1200,"currency":"EUR"}}}`

func TestRecordToolCall(t *testing.T) {
	line := recorded(t, Call{Body: []byte(toolCall), Traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"})
	want := map[string]any{
		"kind":                     "call.decision",
		"mode":                     "observe",
		"ts":                       "2026-11-10T09:15:02.118Z",
		"actor.grade":              "asserted",
		"target.server":            "invoices",
		"target.tool":              "create_payment_draft",
		"target.operation_tier":    "unreviewed",
		"request.parse":            "ok",
		"request.method":           "tools/call",
		"request.body_sha256":      "sha256:b49bad34e478ee722d640414df5b5a5c588dfe5750b092c8a37bb480d3dd4179",
		"args.sha256_of_canonical": "sha256:723353b553d1a8d86c2645fbdd52c347d7a45fd3d4d5cdd68f78857e680ccfa3",
		"logical_op_id":            "sha256:d9a60267aa9b8c5f1cf90542c6b50e9ff7905133e1ba092862d50efb7c353e3b",
		"would_decision.effect":    "not_evaluated",
		"enforced_decision.effect": "allow",
		"correlation.traceparent":  "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
	}
	for path, value := range want {
		if got := member(line, path); got != value {
			t.Errorf("%s: %v, want %v", path, got, value)
		}
	}
	view, _ := json.Marshal(member(line, "args.redacted_view"))
	if string(view) != `{"amount":"number","currency":"string","invoice_id":"string"}` {
		t.Errorf("redacted view %s", view)
	}
}

func bearer(payload string) string {
	encode := base64.RawURLEncoding.EncodeToString
	return "Bearer " + encode([]byte(`{"alg":"RS256"}`)) + "." + encode([]byte(payload)) + ".c2lnbmF0dXJl"
}

// The request of spec/record.md, sent with a delegation token, gives the
// first line of the spec's journal byte for byte.
func TestRecordReproducesTheSpecExample(t *testing.T) {
	data, err := os.ReadFile("../../../spec/examples/journal-v1.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	want, _, _ := bytes.Cut(data, []byte("\n"))

	j := &memoryJournal{}
	s := service(j)
	s.AttemptID = func() string { return "att_01jcb2m6q8zk4t9v3w5x7y8z9a" }
	_, err = s.Record(context.Background(), Call{
		Body:          []byte(toolCall),
		Traceparent:   "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		Authorization: bearer(`{"sub":"alice@example.test","act":{"sub":"svc-invoice-assistant"},"azp":"invoice-assistant"}`),
		UserAgent:     "claude-code/2.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(j.lines[0], want) {
		t.Errorf("got  %s\nwant %s", j.lines[0], want)
	}
}

func TestRecordNeverHoldsTheToken(t *testing.T) {
	j := &memoryJournal{}
	token := bearer(`{"sub":"alice@example.test","azp":"invoice-assistant","secret_claim":"do-not-store"}`)
	for _, body := range []string{toolCall, `{"jsonrpc":"2.0",`} {
		if _, err := service(j).Record(context.Background(), Call{Body: []byte(body), Authorization: token}); err != nil {
			t.Fatal(err)
		}
	}
	for _, line := range j.lines {
		for _, private := range append(strings.Split(strings.TrimPrefix(token, "Bearer "), "."), "do-not-store", "Bearer") {
			if bytes.Contains(line, []byte(private)) {
				t.Errorf("the record holds %q: %s", private, line)
			}
		}
		if !bytes.Contains(line, []byte(`"principal":"alice@example.test"`)) {
			t.Errorf("the record lost the principal: %s", line)
		}
	}
}

func TestRecordNeverHoldsArgumentValues(t *testing.T) {
	j := &memoryJournal{}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"iban":"DE02120300000000202051","holder":"Alice Martin","amount":13370}}}`
	if _, err := service(j).Record(context.Background(), Call{Body: []byte(body)}); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"DE02120300000000202051", "Alice Martin", "13370"} {
		if bytes.Contains(j.lines[0], []byte(value)) {
			t.Errorf("the record holds %q: %s", value, j.lines[0])
		}
	}
}

func TestRecordShapes(t *testing.T) {
	tests := []struct {
		name   string
		call   Call
		want   map[string]any
		absent []string
	}{
		{
			"a request that is not a tool call",
			Call{Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}`)},
			map[string]any{"request.parse": "ok", "request.method": "resources/read"},
			[]string{"target.tool", "target.operation_tier", "args", "logical_op_id", "correlation"},
		},
		{
			"a tool call without a readable name",
			Call{Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":7}}`)},
			map[string]any{"request.parse": "ok", "request.method": "tools/call"},
			[]string{"target.tool", "args", "logical_op_id"},
		},
		{
			"a tool call without arguments",
			Call{Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_invoices"}}`)},
			map[string]any{"request.parse": "ok", "target.tool": "list_invoices"},
			nil,
		},
		{
			"arguments with a number that is not exact",
			Call{Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"iban":12345678901234567891}}}`)},
			map[string]any{"request.parse": "args_not_canonical", "request.reason": "number_not_exact", "target.tool": "pay", "request.method": "tools/call"},
			[]string{"args.sha256_of_canonical", "logical_op_id"},
		},
		{
			"a body that is not JSON",
			Call{Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call"`)},
			map[string]any{"request.parse": "unparsed", "request.reason": "invalid_json", "enforced_decision.effect": "allow"},
			[]string{"request.method", "target.tool", "args", "logical_op_id"},
		},
		{
			"a body with two tool names",
			Call{Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get","name":"pay"}}`)},
			map[string]any{"request.parse": "unparsed", "request.reason": "duplicate_key"},
			[]string{"request.method", "target.tool"},
		},
		{
			"a body over the size limit",
			Call{TooLarge: true},
			map[string]any{"request.parse": "unparsed", "request.reason": "too_large", "target.server": "invoices"},
			[]string{"request.body_sha256", "request.method"},
		},
		{
			"a traceparent that is not well-formed",
			Call{Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`), Traceparent: "00-<script>-00f067aa0ba902b7-01"},
			map[string]any{"request.method": "ping"},
			[]string{"correlation"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			line := recorded(t, tt.call)
			if line == nil {
				t.Fatal("no record")
			}
			for path, value := range tt.want {
				if got := member(line, path); got != value {
					t.Errorf("%s: %v, want %v", path, got, value)
				}
			}
			for _, path := range tt.absent {
				if got := member(line, path); got != nil {
					t.Errorf("%s: %v, want it absent", path, got)
				}
			}
		})
	}
}

func TestInexactArgumentsKeepTheirShape(t *testing.T) {
	line := recorded(t, Call{Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"iban":12345678901234567891}}}`)})
	view, _ := json.Marshal(member(line, "args.redacted_view"))
	if string(view) != `{"iban":"number"}` {
		t.Errorf("redacted view %s", view)
	}
}

// A server that runs a call sent without an id must not run it unrecorded.
func TestCallWithoutAnIDIsRecorded(t *testing.T) {
	line := recorded(t, Call{Body: []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"create_payment_draft","arguments":{"amount":1200}}}`)})
	view, _ := json.Marshal(member(line, "args.redacted_view"))
	if member(line, "request.method") != "tools/call" || member(line, "target.tool") != "create_payment_draft" || string(view) != `{"amount":"number"}` {
		t.Errorf("recorded: %v", line)
	}
	line = recorded(t, Call{Body: []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)})
	if member(line, "request.method") != "notifications/initialized" {
		t.Errorf("recorded: %v", line)
	}
}

func TestNoRecordForAClientsResponse(t *testing.T) {
	if line := recorded(t, Call{Body: []byte(`{"jsonrpc":"2.0","id":3,"result":{}}`)}); line != nil {
		t.Errorf("recorded: %v", line)
	}
}

func TestJournalFailureIsReported(t *testing.T) {
	down := errors.New("disk full")
	id, err := service(&memoryJournal{fail: down}).Record(context.Background(), Call{Body: []byte(toolCall)})
	if !errors.Is(err, down) || id != "" {
		t.Errorf("attempt %q, error %v", id, err)
	}
}

func TestRecordsChain(t *testing.T) {
	j := &memoryJournal{}
	s := service(j)
	for range 5 {
		if _, err := s.Record(context.Background(), Call{Body: []byte(toolCall)}); err != nil {
			t.Fatal(err)
		}
	}
	var prev *record.Link
	for i, line := range j.lines {
		link, err := record.Check(line, prev)
		if err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		prev = &link
	}
}

func TestTraceparentWellFormed(t *testing.T) {
	good := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	if !traceparentWellFormed(good) {
		t.Errorf("%q must pass", good)
	}
	for _, bad := range []string{"", "00", strings.ToUpper(good), good + "-00", good[:54], strings.Replace(good, "4bf9", "4bg9", 1), "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7"} {
		if traceparentWellFormed(bad) {
			t.Errorf("%q must not pass", bad)
		}
	}
}
