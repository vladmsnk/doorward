package journalfile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

func decision(n int) *record.Decision {
	return &record.Decision{
		Header:           record.Header{TS: record.Timestamp(time.Date(2026, 11, 10, 9, 0, 0, n*1_000_000, time.UTC))},
		Mode:             record.ModeObserve,
		AttemptID:        fmt.Sprintf("att_%d", n),
		Actor:            record.Actor{Grade: record.GradeAsserted},
		Target:           record.Target{Server: "invoices"},
		Request:          record.Request{Parse: record.ParseOK, Method: "tools/list", BodySHA256: record.DigestOf([]byte(fmt.Sprint(n)))},
		WouldDecision:    record.Verdict{Effect: record.EffectNotEvaluated},
		EnforcedDecision: record.Verdict{Effect: record.EffectAllow},
	}
}

func open(t *testing.T, path string) *Journal {
	t.Helper()
	j, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

func fill(t *testing.T, path string, records int) {
	t.Helper()
	j := open(t, path)
	for n := range records {
		if err := j.Append(context.Background(), decision(n)); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
}

func lines(t *testing.T, path string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	split := bytes.SplitAfter(data, []byte("\n"))
	return split[:len(split)-1]
}

func TestAppendedRecordsVerify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	fill(t, path, 10_000)
	count, head, err := Verify(path)
	if err != nil || count != 10_000 || head.Seq != 9_999 {
		t.Fatalf("count %d, head %+v, error %v", count, head, err)
	}
}

func TestReopenContinuesTheChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	fill(t, path, 3)
	fill(t, path, 2)
	count, head, err := Verify(path)
	if err != nil || count != 5 || head.Seq != 4 {
		t.Fatalf("count %d, head %+v, error %v", count, head, err)
	}
}

func TestEmptyJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	fill(t, path, 0)
	count, head, err := Verify(path)
	if err != nil || count != 0 || head != nil {
		t.Fatalf("count %d, head %+v, error %v", count, head, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v (%v), want 0600", info.Mode().Perm(), err)
	}
}

func TestSecondWriterIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	first := open(t, path)
	if _, err := Open(path); !errors.Is(err, ErrLocked) {
		t.Fatalf("second writer: %v, want %v", err, ErrLocked)
	}
	if _, _, err := Verify(path); err != nil {
		t.Errorf("a reader is refused while the journal is open: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	open(t, path)
}

func TestOpenRefusesAJournalThatDoesNotVerify(t *testing.T) {
	tests := []struct {
		name     string
		change   func(lines [][]byte) [][]byte
		wantLine string
		want     error
	}{
		{"changed last line", func(l [][]byte) [][]byte { l[4] = bytes.Replace(l[4], []byte("att_4"), []byte("att_9"), 1); return l }, "line 5", record.ErrHashMismatch},
		{"changed first line", func(l [][]byte) [][]byte {
			l[0] = bytes.Replace(l[0], []byte("invoices"), []byte("payments"), 1)
			return l
		}, "line 1", record.ErrHashMismatch},
		{"deleted line", func(l [][]byte) [][]byte { return append(l[:2], l[3:]...) }, "line 3", record.ErrBrokenLink},
		{"swapped lines", func(l [][]byte) [][]byte { l[1], l[2] = l[2], l[1]; return l }, "line 2", record.ErrBrokenLink},
		{"deleted first line", func(l [][]byte) [][]byte { return l[1:] }, "line 1", record.ErrBrokenLink},
		{"blank line", func(l [][]byte) [][]byte { return append(l[:1], append([][]byte{[]byte("\n")}, l[1:]...)...) }, "line 2", record.ErrMalformed},
		{"incomplete last line", func(l [][]byte) [][]byte { l[4] = l[4][:len(l[4])/2]; return l }, "line 5", journal.ErrIncomplete},
		{"last line without its newline", func(l [][]byte) [][]byte { l[4] = bytes.TrimSuffix(l[4], []byte("\n")); return l }, "line 5", journal.ErrIncomplete},
		{"text after the last line", func(l [][]byte) [][]byte { return append(l, []byte("{")) }, "line 6", journal.ErrIncomplete},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "journal.jsonl")
			fill(t, path, 5)
			changed := bytes.Join(tt.change(lines(t, path)), nil)
			if err := os.WriteFile(path, changed, 0o600); err != nil {
				t.Fatal(err)
			}
			j, err := Open(path)
			if !errors.Is(err, tt.want) || j != nil {
				t.Fatalf("Open: %v, want %v", err, tt.want)
			}
			if !bytes.Contains([]byte(err.Error()), []byte(tt.wantLine)) {
				t.Errorf("error %q does not name %s", err, tt.wantLine)
			}
			after, readErr := os.ReadFile(path)
			if readErr != nil || !bytes.Equal(after, changed) {
				t.Error("a refused start changed the file")
			}
		})
	}
}

func TestConcurrentAppendsKeepOneOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	j := open(t, path)
	var wg sync.WaitGroup
	for writer := range 16 {
		wg.Go(func() {
			for n := range 50 {
				if err := j.Append(context.Background(), decision(writer*1000+n)); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	count, head, err := Verify(path)
	if err != nil || count != 800 || head.Seq != 799 {
		t.Fatalf("count %d, head %+v, error %v", count, head, err)
	}
}

func TestRefusedRecordIsNotWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	j := open(t, path)
	if err := j.Append(context.Background(), decision(0)); err != nil {
		t.Fatal(err)
	}
	bad := decision(1)
	bad.Args = &record.Args{}
	if err := j.Append(context.Background(), bad); err == nil {
		t.Fatal("a record without a redacted view was appended")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := j.Append(canceled, decision(2)); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled append: %v", err)
	}
	if err := j.Append(context.Background(), decision(3)); err != nil {
		t.Fatalf("the journal stopped after a refused record: %v", err)
	}
	count, _, err := Verify(path)
	if err != nil || count != 2 {
		t.Fatalf("count %d, error %v", count, err)
	}
}

func TestFailedWriteStopsTheJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	j := open(t, path)
	if err := j.file.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := j.Append(context.Background(), decision(0)); !errors.Is(err, ErrBroken) {
			t.Fatalf("append after a failed write: %v, want %v", err, ErrBroken)
		}
	}
}

func TestAppendAfterClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	j := open(t, path)
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if err := j.Append(context.Background(), decision(0)); err == nil {
		t.Fatal("appended to a closed journal")
	}
}

func TestVerifyMissingFile(t *testing.T) {
	if _, _, err := Verify(filepath.Join(t.TempDir(), "none.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error %v", err)
	}
}
