package journalpg

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/vladmsnk/doorward/internal/app/audit"
	"github.com/vladmsnk/doorward/internal/domain/record"
	"github.com/vladmsnk/doorward/internal/domain/redact"
)

// testURL returns the URL of a fresh, empty schema in the database
// DOORWARD_TEST_POSTGRES_DSN names. Without that variable the test is
// skipped, except in CI, where a missing database must not pass for green.
func testURL(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("DOORWARD_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("DOORWARD_TEST_POSTGRES_DSN is not set in CI")
		}
		t.Skip("DOORWARD_TEST_POSTGRES_DSN is not set")
	}
	schema := "t_" + strings.ToLower(rand.Text())
	admin(t, dsn, "CREATE SCHEMA "+schema)
	t.Cleanup(func() { admin(t, dsn, "DROP SCHEMA "+schema+" CASCADE") })

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

func admin(t *testing.T, databaseURL, sql string) {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if _, err := conn.Exec(context.Background(), sql); err != nil {
		t.Fatal(err)
	}
}

func open(t *testing.T, databaseURL string) *Journal {
	t.Helper()
	j, err := Open(context.Background(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.Close)
	return j
}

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

func fill(t *testing.T, j *Journal, records int) {
	t.Helper()
	for n := range records {
		if err := j.Append(context.Background(), decision(n)); err != nil {
			t.Fatal(err)
		}
	}
}

func verified(t *testing.T, j *Journal, wantCount int) {
	t.Helper()
	count, head, err := j.Verify(context.Background())
	if err != nil || count != wantCount {
		t.Fatalf("%d records (%v), want %d", count, err, wantCount)
	}
	if wantCount > 0 && head.Seq != uint64(wantCount-1) {
		t.Fatalf("head seq %d, want %d", head.Seq, wantCount-1)
	}
}

func TestAppendedRecordsVerify(t *testing.T) {
	j := open(t, testURL(t))
	verified(t, j, 0)
	fill(t, j, 500)
	verified(t, j, 500)
}

func TestReopenContinuesTheChain(t *testing.T) {
	databaseURL := testURL(t)
	fill(t, open(t, databaseURL), 3)
	second := open(t, databaseURL)
	fill(t, second, 2)
	verified(t, second, 5)
}

// Two doorward processes on one database write one chain.
func TestTwoInstancesKeepOneOrder(t *testing.T) {
	databaseURL := testURL(t)
	instances := []*Journal{open(t, databaseURL), open(t, databaseURL)}
	var wg sync.WaitGroup
	for writer := range 16 {
		wg.Go(func() {
			for n := range 25 {
				if err := instances[writer%2].Append(context.Background(), decision(writer*1000+n)); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	verified(t, instances[0], 400)
}

func TestDatabaseRefusesChanges(t *testing.T) {
	databaseURL := testURL(t)
	j := open(t, databaseURL)
	fill(t, j, 3)
	for name, sql := range map[string]string{
		"update":           `UPDATE doorward_journal SET line = replace(line, 'invoices', 'payments') WHERE seq = 1`,
		"update of a hash": `UPDATE doorward_journal SET hash = 'sha256:00' WHERE seq = 2`,
		"delete":           `DELETE FROM doorward_journal WHERE seq = 2`,
		"delete of all":    `DELETE FROM doorward_journal`,
		"truncate":         `TRUNCATE doorward_journal`,
		"a gap":            `INSERT INTO doorward_journal (seq, hash, line) VALUES (7, 'sha256:07', '{"kind":"gap"}')`,
		"a second seq 0":   `INSERT INTO doorward_journal (seq, hash, line) VALUES (0, 'sha256:aa', '{"kind":"gap"}')`,
		"a negative seq":   `INSERT INTO doorward_journal (seq, hash, line) VALUES (-1, 'sha256:bb', '{"kind":"gap"}')`,
		"a line not JSON":  `INSERT INTO doorward_journal (seq, hash, line) VALUES (3, 'sha256:cc', 'not json')`,
		"a written kind":   `INSERT INTO doorward_journal (seq, hash, line, kind) VALUES (3, 'sha256:dd', '{"kind":"gap"}', 'call.decision')`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := j.pool.Exec(context.Background(), sql); err == nil {
				t.Errorf("the database accepted: %s", sql)
			}
		})
	}
	verified(t, j, 3)
}

// What the triggers stop, an owner of the table can still do by removing
// them. The check at start is what finds it.
func TestOpenRefusesAJournalThatDoesNotVerify(t *testing.T) {
	tests := []struct {
		name, sql, wantRecord string
		want                  error
	}{
		{"a changed line", `UPDATE doorward_journal SET line = replace(line, 'att_1', 'att_9') WHERE seq = 1`, "record 1", record.ErrHashMismatch},
		{"a deleted record", `DELETE FROM doorward_journal WHERE seq = 1`, "record 2", record.ErrBrokenLink},
		{"a deleted first record", `DELETE FROM doorward_journal WHERE seq = 0`, "record 1", record.ErrBrokenLink},
		{"a changed hash column", `UPDATE doorward_journal SET hash = 'sha256:00' WHERE seq = 2`, "record 2", ErrRowMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			databaseURL := testURL(t)
			j := open(t, databaseURL)
			fill(t, j, 3)
			admin(t, databaseURL, "ALTER TABLE doorward_journal DISABLE TRIGGER USER; "+tt.sql+"; ALTER TABLE doorward_journal ENABLE TRIGGER USER")

			reopened, err := Open(context.Background(), databaseURL)
			if !errors.Is(err, tt.want) || reopened != nil {
				t.Fatalf("Open: %v, want %v", err, tt.want)
			}
			if !strings.Contains(err.Error(), tt.wantRecord) {
				t.Errorf("error %q does not name %s", err, tt.wantRecord)
			}
		})
	}
}

func TestRefusedRecordIsNotWritten(t *testing.T) {
	j := open(t, testURL(t))
	fill(t, j, 1)
	bad := decision(1)
	bad.Args = &record.Args{}
	if err := j.Append(context.Background(), bad); err == nil {
		t.Fatal("a record without a redacted view was appended")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := j.Append(canceled, decision(2)); err == nil {
		t.Fatal("appended under a canceled context")
	}
	if err := j.Append(context.Background(), decision(3)); err != nil {
		t.Fatalf("the journal stopped after a refused record: %v", err)
	}
	verified(t, j, 2)
}

// An agent chooses these texts. None of them may keep its record out of
// the journal: PostgreSQL's jsonb refuses the escape of U+0000.
func TestTextAnAgentChoseIsStored(t *testing.T) {
	texts := []string{
		"nul\x00inside",
		"\x00",
		`the six characters \u0000 as text`,
		`an escaped backslash \\u0000`,
		"a\x00", "a\ufffd",
		"control \x01\x1f\x7f", "quote \" and backslash \\",
		"line\u2028separator", "astral \U0001F512", "<script>alert(1)</script>",
	}
	j := open(t, testURL(t))
	ctx := context.Background()
	members := map[string]any{}
	for _, text := range texts {
		members[text] = 1
	}
	for n, text := range texts {
		arguments, err := json.Marshal(map[string]any{text: members})
		if err != nil {
			t.Fatal(err)
		}
		view, err := redact.View(arguments)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := record.ArgumentsDigest(arguments)
		if err != nil {
			t.Fatal(err)
		}
		d := decision(n)
		d.Request.Method, d.Target.Tool = text, text
		d.Actor.Agent, d.Actor.Principal, d.Actor.OnBehalfOf = text, text, text
		d.Args = &record.Args{RedactedView: view, SHA256OfCanonical: digest}
		if err := j.Append(ctx, d); err != nil {
			t.Errorf("%q: not recorded: %v", text, err)
		}
	}
	verified(t, j, len(texts))
	calls, err := j.Calls(ctx, 0, len(texts)+1)
	if err != nil || len(calls) != len(texts) {
		t.Errorf("%d of %d records are listed as calls (%v)", len(calls), len(texts), err)
	}
}

func TestOpenRefusesADatabaseThatIsNotUTF8(t *testing.T) {
	dsn := os.Getenv("DOORWARD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("DOORWARD_TEST_POSTGRES_DSN is not set")
	}
	name := "latin1_" + strings.ToLower(rand.Text())
	admin(t, dsn, "CREATE DATABASE "+name+" ENCODING 'LATIN1' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0")
	t.Cleanup(func() { admin(t, dsn, "DROP DATABASE "+name+" WITH (FORCE)") })
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	if _, err := Open(context.Background(), u.String()); err == nil || !strings.Contains(err.Error(), "UTF8") {
		t.Fatalf("opened a LATIN1 database: %v", err)
	}
}

func TestOpenRefusesABadURL(t *testing.T) {
	for _, bad := range []string{"not a url", "postgres://user:s3cr3t-pw@127.0.0.1:1/none?sslmode=bogus"} {
		_, err := Open(context.Background(), bad)
		if err == nil {
			t.Fatalf("%q was opened", bad)
		}
		if strings.Contains(err.Error(), "s3cr3t-pw") {
			t.Errorf("the error holds the password: %v", err)
		}
	}
}

func TestOpenReportsAnUnreachableDatabaseWithoutThePassword(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := Open(ctx, "postgres://doorward:s3cr3t-pw@127.0.0.1:1/none?connect_timeout=2")
	if err == nil {
		t.Fatal("opened a database nobody listens on")
	}
	if strings.Contains(err.Error(), "s3cr3t-pw") {
		t.Errorf("the error holds the password: %v", err)
	}
}

func TestCallsAndRecord(t *testing.T) {
	j := open(t, testURL(t))
	ctx := context.Background()
	for n := range 3 {
		if err := j.Append(ctx, decision(n)); err != nil {
			t.Fatal(err)
		}
		if err := j.Append(ctx, &record.Gap{Reason: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	newest, err := j.Calls(ctx, 0, 2)
	if err != nil || len(newest) != 2 || !strings.Contains(string(newest[0]), `"att_2"`) || !strings.Contains(string(newest[1]), `"att_1"`) {
		t.Fatalf("newest calls %s (%v)", newest, err)
	}
	older, err := j.Calls(ctx, 2, 10)
	if err != nil || len(older) != 1 || !strings.Contains(string(older[0]), `"att_0"`) {
		t.Fatalf("calls before seq 2: %s (%v)", older, err)
	}

	line, err := j.Record(ctx, 1)
	if err != nil || !strings.Contains(string(line), `"kind":"gap"`) {
		t.Errorf("record 1: %s (%v)", line, err)
	}
	if _, err := j.Record(ctx, 6); !errors.Is(err, audit.ErrNotFound) {
		t.Errorf("record 6: %v, want %v", err, audit.ErrNotFound)
	}

	var seqs []uint64
	err = j.Lines(ctx, 3, func(seq uint64, _ string, _ []byte) error { seqs = append(seqs, seq); return nil })
	if err != nil || fmt.Sprint(seqs) != "[4 5]" {
		t.Errorf("lines after 3: %v (%v)", seqs, err)
	}
}
