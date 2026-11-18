package inventory

import (
	"bytes"
	"testing"
	"time"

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

func build(t *testing.T, data []byte) Report {
	t.Helper()
	var b Builder
	for _, line := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
		if err := b.Add(line); err != nil {
			t.Fatal(err)
		}
	}
	return b.Report()
}

func TestBuilder(t *testing.T) {
	report := build(t, export(t, []call{
		{5, "assistant", "svc-assistant", "alice", "tools/call", "get_invoice"},
		{1, "assistant", "svc-assistant", "alice", "tools/call", "get_invoice"},
		{9, "assistant", "svc-assistant", "alice", "tools/call", "get_invoice"},
		{3, "assistant", "svc-assistant", "bob", "tools/call", "get_invoice"},
		{4, "assistant", "svc-assistant", "alice", "tools/call", "create_payment_draft"},
		{2, "assistant", "svc-assistant", "alice", "tools/list", ""},
		{7, "", "", "", "tools/call", "get_invoice"},
		{8, "", "", "", "", ""},
	}))
	if report.Calls != 8 || report.Unreadable != 1 {
		t.Errorf("calls %d, unreadable %d: outcome records must not count", report.Calls, report.Unreadable)
	}
	if !report.First.Equal(at(1)) || !report.Last.Equal(at(9)) {
		t.Errorf("first %v, last %v", report.First, report.Last)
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

func TestBuilderGrowsWithEachRecord(t *testing.T) {
	var b Builder
	if empty := b.Report(); empty.Calls != 0 || len(empty.Rows) != 0 {
		t.Errorf("an empty builder reports %+v", empty)
	}
	data := export(t, []call{{1, "a", "p", "", "tools/list", ""}, {2, "a", "p", "", "tools/list", ""}})
	for i, line := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
		if err := b.Add(line); err != nil {
			t.Fatal(err)
		}
		if got := b.Report(); got.Calls != i+1 || got.Rows[0].Calls != i+1 {
			t.Errorf("after %d records: %+v", i+1, got)
		}
	}
}

func TestBuilderRefusesALineItCannotRead(t *testing.T) {
	var b Builder
	for _, line := range []string{`{"kind":`, `{"kind":"call.decision","ts":"yesterday"}`} {
		if err := b.Add([]byte(line)); err == nil {
			t.Errorf("%s was counted", line)
		}
	}
	if b.Report().Calls != 0 {
		t.Error("a refused line was counted")
	}
}
