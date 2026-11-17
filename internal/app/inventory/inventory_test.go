package inventory

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

func at(minute int) time.Time {
	return time.Date(2026, 11, 10, 9, minute, 0, 0, time.UTC)
}

type call struct {
	minute                       int
	agent, principal, onBehalfOf string
	method, tool                 string
}

// export seals the calls into a journal, with an outcome record after each
// tool call so that the report meets records it must not count.
func export(t *testing.T, calls []call) []byte {
	t.Helper()
	var (
		out  bytes.Buffer
		prev *record.Link
	)
	appendRecord := func(r record.Record) {
		line, err := record.Seal(r, prev)
		if err != nil {
			t.Fatal(err)
		}
		link := record.LinkOf(r)
		prev = &link
		out.Write(line)
		out.WriteByte('\n')
	}
	for _, c := range calls {
		d := &record.Decision{
			Header:           record.Header{TS: record.Timestamp(at(c.minute))},
			Mode:             record.ModeObserve,
			AttemptID:        "att_x",
			Actor:            record.Actor{Agent: c.agent, Principal: c.principal, OnBehalfOf: c.onBehalfOf, Grade: record.GradeAsserted},
			Target:           record.Target{Server: "invoices", Tool: c.tool},
			Request:          record.Request{Parse: record.ParseOK, Method: c.method, BodySHA256: record.DigestOf(nil)},
			WouldDecision:    record.Verdict{Effect: record.EffectNotEvaluated},
			EnforcedDecision: record.Verdict{Effect: record.EffectAllow},
		}
		if c.method == "" {
			d.Request.Parse, d.Request.Reason = record.ParseUnparsed, record.ReasonInvalidJSON
		}
		if c.tool != "" {
			d.Target.OperationTier = record.TierUnreviewed
			d.Args = &record.Args{RedactedView: record.RawJSON(`{"amount":"number"}`)}
		}
		appendRecord(d)
		if c.tool != "" {
			appendRecord(&record.Outcome{Header: record.Header{TS: record.Timestamp(at(c.minute))}, AttemptID: "att_x", Forwarded: true, Result: record.Result{Status: record.StatusOK}})
		}
	}
	return out.Bytes()
}

func TestBuild(t *testing.T) {
	data := export(t, []call{
		{5, "assistant", "svc-assistant", "alice", "tools/call", "get_invoice"},
		{1, "assistant", "svc-assistant", "alice", "tools/call", "get_invoice"},
		{9, "assistant", "svc-assistant", "alice", "tools/call", "get_invoice"},
		{3, "assistant", "svc-assistant", "bob", "tools/call", "get_invoice"},
		{4, "assistant", "svc-assistant", "alice", "tools/call", "create_payment_draft"},
		{2, "assistant", "svc-assistant", "alice", "tools/list", ""},
		{7, "", "", "", "tools/call", "get_invoice"},
		{8, "", "", "", "", ""},
	})
	report, err := Build(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if report.Records != 14 || report.Calls != 8 || report.Unreadable != 1 {
		t.Errorf("records %d, calls %d, unreadable %d", report.Records, report.Calls, report.Unreadable)
	}
	if !report.First.Equal(at(1)) || !report.Last.Equal(at(9)) || !strings.HasPrefix(string(report.Head), "sha256:") {
		t.Errorf("first %v, last %v, head %q", report.First, report.Last, report.Head)
	}
	type summary struct {
		agent, onBehalfOf, method, tool string
		calls, first, last              int
	}
	var got []summary
	for _, row := range report.Rows {
		got = append(got, summary{row.Agent, row.OnBehalfOf, row.Method, row.Tool, row.Calls, row.FirstSeen.Minute(), row.LastSeen.Minute()})
		if row.Grade != record.GradeAsserted || row.Server != "invoices" {
			t.Errorf("row %+v", row)
		}
	}
	want := []summary{
		{"", "", "", "", 1, 8, 8},
		{"", "", "tools/call", "get_invoice", 1, 7, 7},
		{"assistant", "alice", "tools/call", "create_payment_draft", 1, 4, 4},
		{"assistant", "alice", "tools/call", "get_invoice", 3, 1, 9},
		{"assistant", "alice", "tools/list", "", 1, 2, 2},
		{"assistant", "bob", "tools/call", "get_invoice", 1, 3, 3},
	}
	if len(got) != len(want) {
		t.Fatalf("rows\ngot  %v\nwant %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d\ngot  %+v\nwant %+v", i, got[i], want[i])
		}
	}
}

func TestBuildEmptyJournal(t *testing.T) {
	report, err := Build(strings.NewReader(""))
	if err != nil || report.Records != 0 || report.Calls != 0 || report.Head != "" || report.Rows != nil {
		t.Errorf("report %+v, error %v", report, err)
	}
}

// A report is never built from a journal that does not verify.
func TestBuildRefusesAJournalThatDoesNotVerify(t *testing.T) {
	data := export(t, []call{
		{1, "assistant", "svc", "alice", "tools/call", "get_invoice"},
		{2, "assistant", "svc", "alice", "tools/call", "create_payment_draft"},
	})
	lines := bytes.SplitAfter(data, []byte("\n"))
	tests := []struct {
		name     string
		data     []byte
		wantLine string
		want     error
	}{
		{"a changed tool name", bytes.Replace(data, []byte("create_payment_draft"), []byte("get_invoice"), 1), "line 3", record.ErrHashMismatch},
		{"a removed call", bytes.Join([][]byte{lines[0], lines[1], lines[3]}, nil), "line 3", record.ErrBrokenLink},
		{"an incomplete last line", data[:len(data)-10], "line 4", journal.ErrIncomplete},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report, err := Build(bytes.NewReader(tt.data))
			if !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.wantLine) {
				t.Errorf("error %v, want %v at %s", err, tt.want, tt.wantLine)
			}
			if report.Records != 0 || report.Rows != nil {
				t.Errorf("a report came with the error: %+v", report)
			}
		})
	}
}
