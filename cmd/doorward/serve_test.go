package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/vladmsnk/doorward/internal/adapter/cli"
	"github.com/vladmsnk/doorward/internal/adapter/journalpg"
	"github.com/vladmsnk/doorward/internal/adapter/webui"
	"github.com/vladmsnk/doorward/internal/app/audit"
	appjournal "github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// memoryJournal seals records as the database journal does and keeps the
// lines.
type memoryJournal struct {
	mu    sync.Mutex
	lines [][]byte
	head  *record.Link
}

func (j *memoryJournal) Append(_ context.Context, r record.Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	line, err := record.Seal(r, j.head)
	if err != nil {
		return err
	}
	head := record.LinkOf(r)
	j.head, j.lines = &head, append(j.lines, line)
	return nil
}

// The whole of Mode A wired as `doorward serve` wires it: a client calls a
// tool through doorward, and the journal file afterwards verifies and says
// what was called, without the arguments' values or the credential.
func TestServeRecordsWhatPassesThrough(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer upstream-key-123" {
			http.Error(w, "no key", http.StatusUnauthorized)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	journal := &memoryJournal{}
	config := cli.ServeConfig{Upstream: target, Server: "invoices", MaxBodyBytes: 1 << 20}
	doorward := httptest.NewServer(newHandler(config, journal, slog.New(slog.NewTextHandler(io.Discard, nil))))
	defer doorward.Close()

	bodies := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_payment_draft","arguments":{"iban":"DE02120300000000202051","amount":1200}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_invoice","name":"create_payment_draft"}}`,
		`{"jsonrpc":"2.0","id":5,"result":{}}`,
	}
	for _, body := range bodies {
		req, _ := http.NewRequest(http.MethodPost, doorward.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer upstream-key-123")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", body, res.StatusCode)
		}
	}
	data := bytes.Join(journal.lines, []byte("\n"))
	count, _, err := appjournal.Walk(bytes.NewReader(append(data, '\n')), nil)
	if err != nil || count != 5 {
		t.Fatalf("%d records (%v), want 5: the client's response gets none", count, err)
	}
	for _, private := range []string{"upstream-key-123", "DE02120300000000202051"} {
		if bytes.Contains(data, []byte(private)) {
			t.Errorf("the journal holds %q", private)
		}
	}
	var got []string
	ids := map[string]bool{}
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var r struct {
			AttemptID string `json:"attempt_id"`
			Target    struct{ Server, Tool string }
			Request   struct{ Parse, Method, Reason string }
		}
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatal(err)
		}
		ids[r.AttemptID] = true
		got = append(got, strings.Join([]string{r.Target.Server, r.Request.Parse, r.Request.Method, r.Target.Tool, r.Request.Reason}, " "))
	}
	want := []string{
		"invoices ok initialize  ",
		"invoices ok notifications/initialized  ",
		"invoices ok tools/list  ",
		"invoices ok tools/call create_payment_draft ",
		"invoices unparsed   duplicate_key",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("records\ngot  %q\nwant %q", got, want)
	}
	if len(ids) != 5 {
		t.Errorf("attempt IDs are not unique: %v", ids)
	}
}

func TestAttemptIDFitsTheSchema(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		id := newAttemptID()
		if len(id) > 64 || strings.Trim(id, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" || seen[id] {
			t.Fatalf("attempt ID %q", id)
		}
		seen[id] = true
	}
}

// The complete service against PostgreSQL: calls go through the proxy,
// and the audit pages, the export and the check show them.
func TestCallsShowUpInTheAudit(t *testing.T) {
	dsn := os.Getenv("DOORWARD_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("DOORWARD_TEST_POSTGRES_DSN is not set in CI")
		}
		t.Skip("DOORWARD_TEST_POSTGRES_DSN is not set")
	}
	ctx := context.Background()
	schema := "t_" + strings.ToLower(rand.Text())
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(ctx) }()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE") }()
	databaseURL, _ := url.Parse(dsn)
	query := databaseURL.Query()
	query.Set("search_path", schema)
	databaseURL.RawQuery = query.Encode()

	journal, err := journalpg.Open(ctx, databaseURL.String())
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	proxy := httptest.NewServer(newHandler(cli.ServeConfig{Upstream: target, Server: "invoices", MaxBodyBytes: 1 << 20}, journal, logger))
	defer proxy.Close()
	pages := httptest.NewServer(webui.New(webui.Config{Audit: audit.New(journal, time.Now), Log: logger}))
	defer pages.Close()

	page := func(path string) string {
		res, err := http.Get(pages.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", path, res.StatusCode)
		}
		return string(body)
	}
	if !strings.Contains(page("/"), "No calls are recorded yet") {
		t.Error("an empty journal does not say so")
	}

	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_payment_draft","arguments":{"iban":"DE02120300000000202051","amount":1200}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_invoice","name":"create_payment_draft"}}`,
	} {
		req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("User-Agent", "invoice-assistant/1.4")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
	}

	for path, want := range map[string][]string{
		"/":          {`<dt>Records</dt><dd class="num">2</dd>`, "invoice-assistant/1.4", "create_payment_draft", "unreadable body"},
		"/calls":     {"create_payment_draft", "{&#34;amount&#34;:&#34;number&#34;,&#34;iban&#34;:&#34;string&#34;}", "unparsed", "duplicate_key"},
		"/records/0": {"&#34;tool&#34;: &#34;create_payment_draft&#34;"},
		"/verify":    {"Chain intact", `<dt>Records</dt><dd class="num">2</dd>`},
	} {
		body := page(path)
		for _, text := range want {
			if !strings.Contains(body, text) {
				t.Errorf("%s lacks %q", path, text)
			}
		}
		if strings.Contains(body, "DE02120300000000202051") {
			t.Errorf("%s shows an argument value", path)
		}
	}
	count, _, err := appjournal.Walk(strings.NewReader(page("/export.jsonl")), nil)
	if err != nil || count != 2 {
		t.Errorf("the export holds %d records (%v), want 2 that verify", count, err)
	}
}
