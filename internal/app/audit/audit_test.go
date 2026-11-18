package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

// memoryStore is a journal in memory. It records which seq each read
// started after, to show what a look re-reads.
type memoryStore struct {
	lines  [][]byte
	hashes []string
	head   *record.Link
	reads  []int64
	fail   error
}

func (m *memoryStore) append(t *testing.T, r record.Record) {
	t.Helper()
	line, err := record.Seal(r, m.head)
	if err != nil {
		t.Fatal(err)
	}
	link := record.LinkOf(r)
	m.head = &link
	m.lines, m.hashes = append(m.lines, line), append(m.hashes, string(link.Hash))
}

func (m *memoryStore) call(t *testing.T, agent, tool string) {
	t.Helper()
	n := len(m.lines)
	m.append(t, &record.Decision{
		Header:           record.Header{TS: record.Timestamp(time.Date(2026, 11, 10, 9, 0, n, 0, time.UTC))},
		Mode:             record.ModeObserve,
		AttemptID:        fmt.Sprintf("att_%d", n),
		Actor:            record.Actor{Agent: agent, Grade: record.GradeAsserted},
		Target:           record.Target{Server: "invoices", Tool: tool, OperationTier: record.TierUnreviewed},
		Request:          record.Request{Parse: record.ParseOK, Method: "tools/call", BodySHA256: record.DigestOf(nil)},
		Args:             &record.Args{RedactedView: record.RawJSON(`{"amount":"number"}`)},
		WouldDecision:    record.Verdict{Effect: record.EffectNotEvaluated},
		EnforcedDecision: record.Verdict{Effect: record.EffectAllow},
	})
	m.append(t, &record.Outcome{Header: record.Header{TS: record.Timestamp(time.Date(2026, 11, 10, 9, 0, n, 0, time.UTC))}, AttemptID: fmt.Sprintf("att_%d", n), Forwarded: true, Result: record.Result{Status: record.StatusOK}})
}

func (m *memoryStore) Lines(_ context.Context, after int64, visit func(seq uint64, hash string, line []byte) error) error {
	m.reads = append(m.reads, after)
	if m.fail != nil {
		return m.fail
	}
	for seq := after + 1; seq < int64(len(m.lines)); seq++ {
		if err := visit(uint64(seq), m.hashes[seq], m.lines[seq]); err != nil {
			return err
		}
	}
	return nil
}

func (m *memoryStore) Calls(_ context.Context, before uint64, limit int) ([][]byte, error) {
	if m.fail != nil {
		return nil, m.fail
	}
	var out [][]byte
	for seq := len(m.lines) - 1; seq >= 0 && len(out) < limit; seq-- {
		if (before == 0 || uint64(seq) < before) && bytes.Contains(m.lines[seq], []byte(`"kind":"call.decision"`)) {
			out = append(out, m.lines[seq])
		}
	}
	return out, nil
}

func (m *memoryStore) Record(_ context.Context, seq uint64) ([]byte, error) {
	if seq >= uint64(len(m.lines)) {
		return nil, ErrNotFound
	}
	return m.lines[seq], nil
}

var checkTime = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func service(m *memoryStore) *Service {
	return New(m, func() time.Time { return checkTime })
}

func TestOverview(t *testing.T) {
	m := &memoryStore{}
	s := service(m)
	empty, err := s.Overview(context.Background())
	if err != nil || empty.Records != 0 || empty.Head != "" || empty.Calls != 0 || !empty.CheckedAt.Equal(checkTime) {
		t.Fatalf("empty journal: %+v (%v)", empty, err)
	}

	m.call(t, "assistant", "get_invoice")
	m.call(t, "assistant", "get_invoice")
	m.call(t, "coder", "create_payment_draft")
	got, err := s.Overview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Records != 6 || got.Calls != 3 || got.Head != m.head.Hash || len(got.Rows) != 2 || got.Rows[0].Calls != 2 {
		t.Errorf("overview %+v", got)
	}
}

// A look reads the head again and the records written since.
func TestOverviewReadsOnlyWhatIsNew(t *testing.T) {
	m := &memoryStore{}
	s := service(m)
	m.call(t, "assistant", "get_invoice")
	if _, err := s.Overview(context.Background()); err != nil {
		t.Fatal(err)
	}
	m.call(t, "assistant", "get_invoice")
	got, err := s.Overview(context.Background())
	if err != nil || got.Records != 4 || got.Calls != 2 {
		t.Fatalf("overview %+v (%v)", got, err)
	}
	if fmt.Sprint(m.reads) != "[-1 0]" {
		t.Errorf("reads started after %v, want [-1 0]", m.reads)
	}
}

// A journal changed after it was checked is not shown as if it were whole.
func TestOverviewRefusesAJournalThatStoppedVerifying(t *testing.T) {
	tests := []struct {
		name   string
		change func(m *memoryStore)
		want   error
		record string
	}{
		{"a new record that was altered", func(m *memoryStore) { m.lines[2] = bytes.Replace(m.lines[2], []byte("coder"), []byte("other"), 1) }, record.ErrHashMismatch, "record 2"},
		{"a new record that does not follow", func(m *memoryStore) { m.lines[2], m.hashes[2] = m.lines[3], m.hashes[3] }, record.ErrBrokenLink, "record 2"},
		{"a stored hash that is not the record's", func(m *memoryStore) { m.hashes[3] = "sha256:00" }, ErrRowMismatch, "record 3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &memoryStore{}
			s := service(m)
			m.call(t, "assistant", "get_invoice")
			if _, err := s.Overview(context.Background()); err != nil {
				t.Fatal(err)
			}
			m.call(t, "coder", "create_payment_draft")
			tt.change(m)
			got, err := s.Overview(context.Background())
			if !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.record) {
				t.Fatalf("error %v, want %v at %s", err, tt.want, tt.record)
			}
			if got.Records != 0 || got.Rows != nil {
				t.Errorf("an overview came with the error: %+v", got)
			}
		})
	}
}

// Verify trusts nothing checked before: it finds a change to a record
// that an earlier look had passed.
func TestVerifyStartsFromTheFirstRecord(t *testing.T) {
	m := &memoryStore{}
	s := service(m)
	m.call(t, "assistant", "get_invoice")
	m.call(t, "assistant", "get_invoice")
	if _, err := s.Overview(context.Background()); err != nil {
		t.Fatal(err)
	}
	state, err := s.Verify(context.Background())
	if err != nil || state.Records != 4 || state.Head != m.head.Hash {
		t.Fatalf("state %+v (%v)", state, err)
	}

	m.lines[0] = bytes.Replace(m.lines[0], []byte("assistant"), []byte("somebody"), 1)
	if _, err := s.Overview(context.Background()); err != nil {
		t.Fatalf("the look re-read old records: %v", err)
	}
	if _, err := s.Verify(context.Background()); !errors.Is(err, record.ErrHashMismatch) || !strings.Contains(err.Error(), "record 0") {
		t.Errorf("verify: %v, want a hash mismatch at record 0", err)
	}
	if _, err := s.Record(context.Background(), 0); !errors.Is(err, ErrNotAsChecked) {
		t.Errorf("the altered record was shown: %v", err)
	}
}

// A record changed, replaced or removed after it was checked is not shown.
func TestOnlyWhatWasCheckedIsShown(t *testing.T) {
	ctx := context.Background()
	forged := func(m *memoryStore, seq int) {
		m.lines[seq] = bytes.Replace(m.lines[seq], []byte("assistant"), []byte("somebody"), 1)
	}
	tests := []struct {
		name   string
		change func(m *memoryStore)
		read   func(s *Service) error
		record string
	}{
		{"calls: an old record altered", func(m *memoryStore) { forged(m, 0) },
			func(s *Service) error { _, err := s.Calls(ctx, 0, 10); return err }, "record 0"},
		{"record: an old record altered", func(m *memoryStore) { forged(m, 2) },
			func(s *Service) error { _, err := s.Record(ctx, 2); return err }, "record 2"},
		{"record: an old record swapped for another", func(m *memoryStore) { m.lines[1] = m.lines[3] },
			func(s *Service) error { _, err := s.Record(ctx, 1); return err }, "record 1"},
		{"overview: the last records removed", func(m *memoryStore) { m.lines, m.hashes = m.lines[:4], m.hashes[:4] },
			func(s *Service) error { _, err := s.Overview(ctx); return err }, "record 5"},
		{"calls: the last records removed", func(m *memoryStore) { m.lines, m.hashes = m.lines[:2], m.hashes[:2] },
			func(s *Service) error { _, err := s.Calls(ctx, 0, 10); return err }, "record 5"},
		{"overview: the head altered", func(m *memoryStore) { m.lines[5] = bytes.Replace(m.lines[5], []byte("att_4"), []byte("att_9"), 1) },
			func(s *Service) error { _, err := s.Overview(ctx); return err }, "record 5"},
		{"record: everything removed", func(m *memoryStore) { m.lines, m.hashes = nil, nil },
			func(s *Service) error { _, err := s.Record(ctx, 0); return err }, "record 5"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &memoryStore{}
			s := service(m)
			for range 3 {
				m.call(t, "assistant", "get_invoice")
			}
			if _, err := s.Overview(ctx); err != nil {
				t.Fatal(err)
			}
			tt.change(m)
			for range 2 {
				if err := tt.read(s); !errors.Is(err, ErrNotAsChecked) || !strings.Contains(err.Error(), tt.record) {
					t.Fatalf("error %v, want %v at %s", err, ErrNotAsChecked, tt.record)
				}
			}
		})
	}
}

// A removed record leaves the view where it was: records written after
// the removal do not make the failure go away.
func TestARemovedHeadKeepsFailing(t *testing.T) {
	ctx := context.Background()
	m := &memoryStore{}
	s := service(m)
	m.call(t, "assistant", "get_invoice")
	if _, err := s.Overview(ctx); err != nil {
		t.Fatal(err)
	}
	m.lines, m.hashes, m.head = m.lines[:1], m.hashes[:1], &record.Link{Seq: 0, Hash: record.Digest(m.hashes[0])}
	m.call(t, "assistant", "get_invoice")
	for range 2 {
		if _, err := s.Overview(ctx); !errors.Is(err, ErrNotAsChecked) {
			t.Fatalf("error %v, want %v", err, ErrNotAsChecked)
		}
	}
}

func TestExportStopsAtARecordThatFails(t *testing.T) {
	m := &memoryStore{}
	s := service(m)
	m.call(t, "assistant", "get_invoice")
	m.call(t, "assistant", "get_invoice")
	m.lines[2] = bytes.Replace(m.lines[2], []byte("assistant"), []byte("somebody"), 1)
	var out bytes.Buffer
	err := s.Export(context.Background(), &out)
	if !errors.Is(err, record.ErrHashMismatch) || !strings.Contains(err.Error(), "record 2") {
		t.Fatalf("error %v, want a hash mismatch at record 2", err)
	}
	if want := string(bytes.Join(m.lines[:2], []byte("\n"))) + "\n"; out.String() != want {
		t.Errorf("the export holds more than the records that passed:\n%s", out.String())
	}
}

func TestCalls(t *testing.T) {
	m := &memoryStore{}
	s := service(m)
	for n := range 5 {
		m.call(t, "assistant", fmt.Sprintf("tool_%d", n))
	}
	first, err := s.Calls(context.Background(), 0, 2)
	if err != nil || len(first) != 2 || first[0].Target.Tool != "tool_4" || first[1].Target.Tool != "tool_3" || first[0].Seq != 8 {
		t.Fatalf("first page %+v (%v)", first, err)
	}
	next, err := s.Calls(context.Background(), first[1].Seq, 10)
	if err != nil || len(next) != 3 || next[0].Target.Tool != "tool_2" || next[2].Seq != 0 {
		t.Fatalf("next page %+v (%v)", next, err)
	}
	if string(first[0].Args.RedactedView) != `{"amount":"number"}` || first[0].Hash == "" {
		t.Errorf("a call lost its arguments' shape or its hash: %+v", first[0])
	}
}

func TestRecord(t *testing.T) {
	m := &memoryStore{}
	s := service(m)
	m.call(t, "assistant", "get_invoice")
	pretty, err := s.Record(context.Background(), 1)
	if err != nil || !bytes.Contains(pretty, []byte("\n  \"kind\": \"call.outcome\"")) {
		t.Errorf("record 1: %s (%v)", pretty, err)
	}
	if _, err := s.Record(context.Background(), 2); !errors.Is(err, ErrNotFound) {
		t.Errorf("record 2: %v, want %v", err, ErrNotFound)
	}
}

func TestExportIsTheJournal(t *testing.T) {
	m := &memoryStore{}
	s := service(m)
	m.call(t, "assistant", "get_invoice")
	m.call(t, "coder", "create_payment_draft")
	var out bytes.Buffer
	if err := s.Export(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	if want := string(bytes.Join(m.lines, []byte("\n"))) + "\n"; out.String() != want {
		t.Errorf("export\ngot  %s\nwant %s", out.String(), want)
	}
}

func TestStoreFailureReachesTheCaller(t *testing.T) {
	down := errors.New("the database does not answer")
	s := service(&memoryStore{fail: down})
	if _, err := s.Overview(context.Background()); !errors.Is(err, down) {
		t.Errorf("overview: %v", err)
	}
	if _, err := s.Verify(context.Background()); !errors.Is(err, down) {
		t.Errorf("verify: %v", err)
	}
	if _, err := s.Calls(context.Background(), 0, 10); !errors.Is(err, down) {
		t.Errorf("calls: %v", err)
	}
	if err := s.Export(context.Background(), &bytes.Buffer{}); !errors.Is(err, down) {
		t.Errorf("export: %v", err)
	}
}
