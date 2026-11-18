package webui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/audit"
	"github.com/vladmsnk/doorward/internal/app/inventory"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

const hostile = `<script>alert('x')</script>`

type fakeAudit struct {
	overviewErr, verifyErr, callsErr, recordErr, exportErr error
	calls                                                  []record.Decision
	askedBefore                                            uint64
}

var checkedAt = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func (f *fakeAudit) state() audit.State {
	return audit.State{Records: 7, Head: "sha256:abc123", CheckedAt: checkedAt}
}

func (f *fakeAudit) Overview(context.Context) (audit.Overview, error) {
	if f.overviewErr != nil {
		return audit.Overview{}, f.overviewErr
	}
	at := time.Date(2026, 11, 10, 9, 4, 0, 0, time.UTC)
	return audit.Overview{State: f.state(), Report: inventory.Report{
		Calls: 3, Unreadable: 1, First: at, Last: at,
		Rows: []inventory.Row{
			{Grade: record.GradeAsserted, Server: "invoices", Calls: 1, FirstSeen: at, LastSeen: at},
			{Agent: "invoice-assistant", Principal: "svc-invoice-assistant", OnBehalfOf: "alice@example.test", Grade: record.GradeAsserted, Server: "invoices", Method: "tools/call", Tool: hostile, Calls: 2, FirstSeen: at, LastSeen: at},
		},
	}}, nil
}

func (f *fakeAudit) Verify(context.Context) (audit.State, error) { return f.state(), f.verifyErr }

func (f *fakeAudit) Calls(_ context.Context, before uint64, limit int) ([]record.Decision, error) {
	f.askedBefore = before
	if f.callsErr != nil {
		return nil, f.callsErr
	}
	if len(f.calls) > limit {
		return f.calls[:limit], nil
	}
	return f.calls, nil
}

func (f *fakeAudit) Record(_ context.Context, seq uint64) ([]byte, error) {
	if f.recordErr != nil {
		return nil, f.recordErr
	}
	if seq >= 7 {
		return nil, audit.ErrNotFound
	}
	return fmt.Appendf(nil, "{\n  \"seq\": %d,\n  \"tool\": %q\n}", seq, hostile), nil
}

func (f *fakeAudit) Export(_ context.Context, w io.Writer) error {
	_, _ = io.WriteString(w, "{\"seq\":0}\n{\"seq\":1}\n")
	return f.exportErr
}

func decisions(count int) []record.Decision {
	var out []record.Decision
	for n := count; n > 0; n-- {
		d := record.Decision{
			Header:  record.Header{Seq: uint64(n) * 2, TS: record.Timestamp(time.Date(2026, 11, 10, 9, 0, n, 0, time.UTC))},
			Actor:   record.Actor{Agent: "invoice-assistant", Grade: record.GradeAsserted},
			Target:  record.Target{Server: "invoices", Tool: "get_invoice"},
			Request: record.Request{Parse: record.ParseOK, Method: "tools/call"},
			Args:    &record.Args{RedactedView: record.RawJSON(`{"invoice_id":"string"}`)},
		}
		out = append(out, d)
	}
	return out
}

// syncBuffer is a log the server writes while the test reads.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fixture struct {
	audit *fakeAudit
	log   *syncBuffer
	url   string
}

func start(t *testing.T, password string) *fixture {
	t.Helper()
	f := &fixture{audit: &fakeAudit{calls: decisions(3)}, log: &syncBuffer{}}
	server := httptest.NewServer(New(Config{Audit: f.audit, Password: password, Log: slog.New(slog.NewTextHandler(f.log, nil))}))
	t.Cleanup(server.Close)
	f.url = server.URL
	return f
}

func get(t *testing.T, target string) (int, http.Header, string) {
	t.Helper()
	res, err := http.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, string(body)
}

func TestPages(t *testing.T) {
	f := start(t, "")
	tests := []struct {
		path   string
		status int
		want   []string
	}{
		{"/", 200, []string{"Chain checked", `<dt>Records</dt><dd class="num">7</dd>`, "2026-11-18 12:00:00 UTC", "<code>sha256:abc123</code>", "invoice-assistant", "alice@example.test", ">unknown<", "unreadable body", "<dt>Unreadable bodies</dt><dd>1</dd>", "<dt>Agents</dt><dd>2</dd>", `<progress value="1" max="2"`, "as the caller claimed", `<a href="/" aria-current="page">`}},
		{"/calls", 200, []string{`<a href="/records/6">6</a>`, `<a href="/calls" aria-current="page">`, "get_invoice", "{&#34;invoice_id&#34;:&#34;string&#34;}", "2026-11-10 09:00:03"}},
		{"/records/3", 200, []string{"Record 3", `<a class="button" href="/records/2">Previous</a>`, `<a class="button" href="/records/4">Next</a>`, "&#34;seq&#34;: 3"}},
		{"/records/0", 200, []string{`<a class="button" href="/records/1">Next</a>`}},
		{"/records/6", 200, []string{`<a class="button" href="/records/5">Previous</a>`}},
		{"/verify", 200, []string{"Chain intact", `<dt>Records</dt><dd class="num">7</dd>`, "sha256:abc123", `<a href="/export.jsonl">export</a>`}},
		{"/records/7", 404, []string{"No such record"}},
		{"/records/-1", 404, []string{"No such record"}},
		{"/records/abc", 404, []string{"No such record"}},
		{"/calls?before=abc", 400, []string{"Not a record number"}},
		{"/nope", 404, nil},
		{"/records/", 404, nil},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			status, _, body := get(t, f.url+tt.path)
			if status != tt.status {
				t.Errorf("status %d, want %d", status, tt.status)
			}
			for _, want := range tt.want {
				if !strings.Contains(body, want) {
					t.Errorf("the page lacks %q\n%s", want, body)
				}
			}
		})
	}
	if _, _, body := get(t, f.url+"/records/0"); strings.Contains(body, "Previous") {
		t.Error("the first record links to one before it")
	}
	if _, _, body := get(t, f.url+"/records/6"); strings.Contains(body, ">Next<") {
		t.Error("the last record links to one after it")
	}
}

func TestCallsPaging(t *testing.T) {
	f := start(t, "")
	f.audit.calls = decisions(pageSize + 5)
	_, _, body := get(t, f.url+"/calls?before=400")
	if f.audit.askedBefore != 400 {
		t.Errorf("asked for calls before %d, want 400", f.audit.askedBefore)
	}
	last := f.audit.calls[pageSize-1].Seq
	if !strings.Contains(body, fmt.Sprintf(`<a class="button" href="/calls?before=%d">Older calls</a>`, last)) {
		t.Errorf("no link to the calls before record %d", last)
	}

	f.audit.calls = decisions(2)
	if _, _, body := get(t, f.url+"/calls"); strings.Contains(body, "Older calls") {
		t.Error("a page that is not full links to older calls")
	}
	f.audit.calls = nil
	if _, _, body := get(t, f.url+"/calls?before=3"); !strings.Contains(body, "No calls before record 3") {
		t.Errorf("empty page: %s", body)
	}
}

// Text an agent chose is shown, never run (P-3).
func TestPagesEscapeWhatAnAgentWrote(t *testing.T) {
	f := start(t, "")
	f.audit.calls[0].Target.Tool = hostile
	f.audit.calls[0].Actor.Agent = `"><img src=x onerror=alert(1)>`
	for _, path := range []string{"/", "/calls", "/records/1"} {
		_, _, body := get(t, f.url+path)
		if strings.Contains(body, "<script>alert") || strings.Contains(body, "<img src=x") {
			t.Errorf("%s holds markup an agent wrote", path)
		}
		if !strings.Contains(body, "&lt;script&gt;alert") {
			t.Errorf("%s does not show the text", path)
		}
	}
}

// A direction override or a zero-width character can make one name read
// as another. The pages name such a character instead of leaving it unseen.
func TestPagesShowWhatWouldNotShow(t *testing.T) {
	f := start(t, "")
	f.audit.calls[0].Target.Tool = "get_invoice\u202etfard_tnemyap\u200b"
	f.audit.calls[0].Actor.Agent = "invoice\u00a0assistant"
	f.audit.calls[0].Request.Method = "tools/call\nforged"
	_, _, body := get(t, f.url+"/calls")
	for _, raw := range []string{"\u202e", "\u200b", "\u00a0", "call\nforged"} {
		if strings.Contains(body, raw) {
			t.Errorf("the calls page holds %q as it was sent", raw)
		}
	}
	for _, named := range []string{
		`get_invoice<span class="unseen">U&#43;202E</span>tfard_tnemyap<span class="unseen">U&#43;200B</span>`,
		`invoice<span class="unseen">U&#43;A0</span>assistant`,
		`tools/call<span class="unseen">U&#43;A</span>forged`,
	} {
		if !strings.Contains(body, named) {
			t.Errorf("the calls page does not hold %s", named)
		}
	}
}

func TestPieces(t *testing.T) {
	tests := []struct{ text, want string }{
		{"", ""},
		{"get_invoice", "get_invoice"},
		{"za\u017c\u00f3\u0142\u0107 \u8bf7\u6c42", "za\u017c\u00f3\u0142\u0107 \u8bf7\u6c42"},
		{"a\u202eb", "a[U+202E]b"},
		{"\u200b", "[U+200B]"},
		{"\ufeffa\u2028", "[U+FEFF]a[U+2028]"},
		{"a\x7f\tb", "a[U+7F][U+9]b"},
		{"tag\U000e0041", "tag[U+E0041]"},
	}
	for _, tt := range tests {
		var got strings.Builder
		for _, p := range pieces(tt.text) {
			if p.Unseen {
				got.WriteString("[" + p.Text + "]")
			} else {
				got.WriteString(p.Text)
			}
		}
		if got.String() != tt.want {
			t.Errorf("%q: got %q, want %q", tt.text, got.String(), tt.want)
		}
	}
}

// Without a password, a request that names another host is refused: a web
// page can point its own name at 127.0.0.1 (DNS rebinding).
func TestWithoutAPasswordOnlyThisMachineIsAnswered(t *testing.T) {
	open := New(Config{Audit: &fakeAudit{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	locked := New(Config{Audit: &fakeAudit{}, Password: "s3cret", Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	ask := func(h http.Handler, host string, withPassword bool) (int, string) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = host
		if withPassword {
			req.SetBasicAuth(userName, "s3cret")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	for _, host := range []string{"127.0.0.1:8081", "localhost:8081", "localhost", "[::1]:8081", "[::1]", "127.0.0.2:9"} {
		if status, _ := ask(open, host, false); status != http.StatusOK {
			t.Errorf("Host %q: status %d, want 200", host, status)
		}
	}
	for _, host := range []string{"attacker.example:8081", "attacker.example", "127.0.0.1.attacker.example:8081", "localhost.attacker.example", "10.0.0.5:8081", "", "localhost:8081@attacker.example"} {
		status, body := ask(open, host, false)
		if status != http.StatusForbidden || strings.Contains(body, "invoice-assistant") {
			t.Errorf("Host %q: status %d\n%s", host, status, body)
		}
	}
	if status, _ := ask(locked, "audit.internal.example", true); status != http.StatusOK {
		t.Errorf("with the password, another host name: status %d, want 200", status)
	}
}

func TestEveryAnswerCarriesTheHeaders(t *testing.T) {
	f := start(t, "")
	for _, path := range []string{"/", "/calls", "/verify", "/export.jsonl", "/style.css", "/nope", "/records/99"} {
		_, header, _ := get(t, f.url+path)
		if csp := header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") {
			t.Errorf("%s: Content-Security-Policy %q", path, csp)
		}
		if header.Get("X-Content-Type-Options") != "nosniff" || header.Get("Cache-Control") != "no-store" || header.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: headers %v", path, header)
		}
	}
}

func TestPagesChangeNothing(t *testing.T) {
	f := start(t, "")
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		for _, path := range []string{"/", "/calls", "/records/1", "/verify", "/export.jsonl"} {
			req, _ := http.NewRequest(method, f.url+path, strings.NewReader("x=1"))
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: status %d, want 405", method, path, res.StatusCode)
			}
		}
	}
}

func TestPassword(t *testing.T) {
	f := start(t, "correct horse")
	request := func(user, password string, withAuth bool, path string) int {
		req, _ := http.NewRequest(http.MethodGet, f.url+path, nil)
		if withAuth {
			req.SetBasicAuth(user, password)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode == http.StatusUnauthorized {
			body, _ := io.ReadAll(res.Body)
			if !strings.Contains(res.Header.Get("WWW-Authenticate"), "Basic") || strings.Contains(string(body), "invoice-assistant") {
				t.Errorf("a refused request got: %v %s", res.Header, body)
			}
		}
		return res.StatusCode
	}
	for _, path := range []string{"/", "/calls", "/records/1", "/verify", "/export.jsonl", "/style.css", "/nope"} {
		if got := request("", "", false, path); got != http.StatusUnauthorized {
			t.Errorf("%s without credentials: %d", path, got)
		}
	}
	refused := []struct{ user, password string }{
		{"doorward", "wrong"}, {"doorward", ""}, {"doorward", "correct horse "}, {"doorward", "correct"},
		{"admin", "correct horse"}, {"", "correct horse"}, {"DOORWARD", "correct horse"},
	}
	for _, c := range refused {
		if got := request(c.user, c.password, true, "/"); got != http.StatusUnauthorized {
			t.Errorf("%q / %q: %d, want 401", c.user, c.password, got)
		}
	}
	if got := request("doorward", "correct horse", true, "/"); got != http.StatusOK {
		t.Errorf("the right password: %d", got)
	}
}

func TestExport(t *testing.T) {
	f := start(t, "")
	status, header, body := get(t, f.url+"/export.jsonl")
	if status != 200 || body != "{\"seq\":0}\n{\"seq\":1}\n" {
		t.Errorf("status %d, body %q", status, body)
	}
	if header.Get("Content-Type") != "application/x-ndjson" || !strings.Contains(header.Get("Content-Disposition"), "doorward-journal.jsonl") {
		t.Errorf("headers %v", header)
	}
}

// A download that stops early must not look complete.
func TestExportThatFailsIsCutOff(t *testing.T) {
	f := start(t, "")
	f.audit.exportErr = errors.New("connection to the database lost")
	req, _ := http.NewRequest(http.MethodGet, f.url+"/export.jsonl", nil)
	res, err := http.DefaultClient.Do(req)
	if err == nil {
		defer func() { _ = res.Body.Close() }()
		_, err = io.ReadAll(res.Body)
	}
	if err == nil {
		t.Error("the download ended as if it were whole")
	}
	if !strings.Contains(f.log.String(), "the export stopped") {
		t.Errorf("log: %s", f.log)
	}
}

func TestJournalThatDoesNotVerifyIsNotShown(t *testing.T) {
	for _, failure := range []error{record.ErrHashMismatch, record.ErrBrokenLink, record.ErrMalformed, audit.ErrRowMismatch, audit.ErrNotAsChecked} {
		f := start(t, "")
		f.audit.overviewErr = fmt.Errorf("record 4: %w", failure)
		f.audit.verifyErr = f.audit.overviewErr
		for _, path := range []string{"/", "/calls", "/records/1", "/verify"} {
			status, _, body := get(t, f.url+path)
			if status != 200 || !strings.Contains(body, "The journal does not verify") || !strings.Contains(body, "record 4") {
				t.Errorf("%s with %v: status %d\n%s", path, failure, status, body)
			}
			if strings.Contains(body, "invoice-assistant") || strings.Contains(body, "Chain checked") {
				t.Errorf("%s shows the journal although it does not verify", path)
			}
		}
	}
}

func TestDatabaseFailureSaysNothingOfItsCause(t *testing.T) {
	cause := errors.New("failed to connect to host=db.internal user=doorward")
	for path, break_ := range map[string]func(f *fakeAudit){
		"/":          func(f *fakeAudit) { f.overviewErr = cause },
		"/calls":     func(f *fakeAudit) { f.callsErr = cause },
		"/records/1": func(f *fakeAudit) { f.recordErr = cause },
		"/verify":    func(f *fakeAudit) { f.verifyErr = cause },
	} {
		f := start(t, "")
		break_(f.audit)
		status, _, body := get(t, f.url+path)
		if status != http.StatusInternalServerError || strings.Contains(body, "db.internal") {
			t.Errorf("%s: status %d\n%s", path, status, body)
		}
		if !strings.Contains(f.log.String(), "db.internal") {
			t.Errorf("%s: the cause is not in the log: %s", path, f.log)
		}
	}
}
