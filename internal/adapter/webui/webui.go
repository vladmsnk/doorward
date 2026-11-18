// Package webui shows the audit to a person: pages over the journal,
// read-only. The rules are in spec/audit-ui.md.
package webui

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/vladmsnk/doorward/internal/app/audit"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type Audit interface {
	Overview(ctx context.Context) (audit.Overview, error)
	Verify(ctx context.Context) (audit.State, error)
	Calls(ctx context.Context, before uint64, limit int) ([]record.Decision, error)
	Record(ctx context.Context, seq uint64) ([]byte, error)
	Export(ctx context.Context, w io.Writer) error
}

type Config struct {
	Audit Audit
	// Password, when set, is asked of every request, with the user name
	// "doorward". Without one the pages answer only requests made to a
	// loopback address or to localhost.
	Password string
	Log      *slog.Logger
}

const (
	userName = "doorward"
	pageSize = 50
)

//go:embed assets
var assets embed.FS

type handler struct {
	config Config
	pages  map[string]*template.Template
}

func New(c Config) http.Handler {
	h := &handler{config: c, pages: map[string]*template.Template{}}
	funcs := template.FuncMap{
		"when":  func(t any) string { return utc(t).Format("2006-01-02 15:04:05 UTC") },
		"clock": func(t any) string { return utc(t).Format("2006-01-02 15:04:05") },
		"known": func(value string) string {
			if value == "" {
				return "unknown"
			}
			return value
		},
		"text":   func(raw record.RawJSON) string { return string(raw) },
		"pieces": pieces,
	}
	for _, page := range []string{"overview", "calls", "record", "verify", "problem"} {
		// html/template escapes every value for the place it is written
		// to: text an agent chose cannot become markup or script (P-3).
		h.pages[page] = template.Must(template.New(page).Funcs(funcs).ParseFS(assets, "assets/layout.html", "assets/"+page+".html"))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.overview)
	mux.HandleFunc("GET /calls", h.calls)
	mux.HandleFunc("GET /records/{seq}", h.record)
	mux.HandleFunc("GET /verify", h.verify)
	mux.HandleFunc("GET /export.jsonl", h.export)
	mux.HandleFunc("GET /style.css", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, assets, "assets/style.css")
	})
	return h.guard(mux)
}

// guard sets the headers of every answer and asks for the password.
func (h *handler) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Cache-Control", "no-store")
		if h.config.Password != "" && !h.authorized(r) {
			header.Set("WWW-Authenticate", `Basic realm="doorward audit", charset="UTF-8"`)
			http.Error(w, "the audit needs a user name and password", http.StatusUnauthorized)
			return
		}
		// A web page can point a name of its own at 127.0.0.1 and have the
		// reader's browser ask for the audit (DNS rebinding). Such a
		// request names that page's host, not this machine.
		if h.config.Password == "" && !loopbackHost(r.Host) {
			http.Error(w, "without a password the audit answers on this machine only", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func loopbackHost(hostport string) bool {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = strings.Trim(hostport, "[]"), ""
	}
	if strings.Trim(port, "0123456789") != "" {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func (h *handler) authorized(r *http.Request) bool {
	user, password, ok := r.BasicAuth()
	// Hashing first makes the comparison take the same time whatever the
	// length of what was sent.
	given, want := sha256.Sum256([]byte(password)), sha256.Sum256([]byte(h.config.Password))
	return ok && user == userName && subtle.ConstantTimeCompare(given[:], want[:]) == 1
}

type page struct {
	Nav      string // the page's name, for the navigation
	State    *audit.State
	Report   *audit.Overview
	Agents   int // distinct agents in Report
	MaxCalls int // the largest count in Report, the scale of its bars
	Calls    []record.Decision
	Before   uint64
	Older    uint64
	Seq      uint64
	Lines    []string
	Verified *audit.State
	Title    string
	Detail   string
}

func (p page) HasPrevious() bool { return p.Seq > 0 }
func (p page) Previous() uint64  { return p.Seq - 1 }
func (p page) HasNext() bool     { return p.State != nil && p.Seq+1 < uint64(p.State.Records) } //nolint:gosec // a count is not negative
func (p page) Next() uint64      { return p.Seq + 1 }

// state brings the checked view up to date. It answers the request itself,
// and reports false, when the journal cannot be shown.
func (h *handler) state(w http.ResponseWriter, r *http.Request) (audit.Overview, bool) {
	overview, err := h.config.Audit.Overview(r.Context())
	if err != nil {
		h.problem(w, r, err)
		return audit.Overview{}, false
	}
	return overview, true
}

func (h *handler) overview(w http.ResponseWriter, r *http.Request) {
	if overview, ok := h.state(w, r); ok {
		p := page{State: &overview.State, Report: &overview}
		agents := map[string]bool{}
		for _, row := range overview.Rows {
			agents[row.Agent] = true
			p.MaxCalls = max(p.MaxCalls, row.Calls)
		}
		p.Agents = len(agents)
		h.render(w, http.StatusOK, "overview", p)
	}
}

func (h *handler) calls(w http.ResponseWriter, r *http.Request) {
	var before uint64
	if text := r.URL.Query().Get("before"); text != "" {
		var err error
		if before, err = strconv.ParseUint(text, 10, 63); err != nil {
			h.render(w, http.StatusBadRequest, "problem", page{Title: "Not a record number", Detail: "\"before\" takes the number of a record."})
			return
		}
	}
	overview, ok := h.state(w, r)
	if !ok {
		return
	}
	calls, err := h.config.Audit.Calls(r.Context(), before, pageSize)
	if err != nil {
		h.problem(w, r, err)
		return
	}
	p := page{State: &overview.State, Calls: calls, Before: before}
	if len(calls) == pageSize {
		p.Older = calls[len(calls)-1].Seq
	}
	h.render(w, http.StatusOK, "calls", p)
}

func (h *handler) record(w http.ResponseWriter, r *http.Request) {
	seq, err := strconv.ParseUint(r.PathValue("seq"), 10, 63)
	if err != nil {
		h.problem(w, r, audit.ErrNotFound)
		return
	}
	overview, ok := h.state(w, r)
	if !ok {
		return
	}
	text, err := h.config.Audit.Record(r.Context(), seq)
	if err != nil {
		h.problem(w, r, err)
		return
	}
	h.render(w, http.StatusOK, "record", page{State: &overview.State, Seq: seq, Lines: strings.Split(string(text), "\n")})
}

func (h *handler) verify(w http.ResponseWriter, r *http.Request) {
	verified, err := h.config.Audit.Verify(r.Context())
	if err != nil {
		h.problem(w, r, err)
		return
	}
	h.render(w, http.StatusOK, "verify", page{Verified: &verified})
}

func (h *handler) export(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="doorward-journal.jsonl"`)
	if err := h.config.Audit.Export(r.Context(), w); err != nil {
		h.config.Log.Error("the export stopped", "error", err)
		// The status has gone out already. Cutting the connection is the
		// one way left to say the file is not whole.
		panic(http.ErrAbortHandler)
	}
}

// problem answers for a request that cannot be served. A journal that
// does not verify is said in full; any other failure only in the log.
func (h *handler) problem(w http.ResponseWriter, _ *http.Request, err error) {
	switch {
	case errors.Is(err, audit.ErrNotFound):
		h.render(w, http.StatusNotFound, "problem", page{Title: "No such record", Detail: "The journal holds no record with that number."})
	case errors.Is(err, record.ErrHashMismatch), errors.Is(err, record.ErrBrokenLink), errors.Is(err, record.ErrMalformed), errors.Is(err, audit.ErrRowMismatch), errors.Is(err, audit.ErrNotAsChecked):
		h.config.Log.Error("the journal does not verify", "error", err)
		h.render(w, http.StatusOK, "problem", page{Title: "The journal does not verify", Detail: "Nothing is shown from a journal that fails its check. First failure: " + err.Error() + "."})
	default:
		h.config.Log.Error("the audit cannot be read", "error", err)
		h.render(w, http.StatusInternalServerError, "problem", page{Title: "The audit cannot be read right now", Detail: "Doorward could not read its journal. The cause is in doorward's log."})
	}
}

func (h *handler) render(w http.ResponseWriter, status int, name string, data page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	data.Nav = name
	if err := h.pages[name].ExecuteTemplate(w, "layout", data); err != nil {
		h.config.Log.Error("a page could not be written", "page", name, "error", err)
	}
}

// piece is a run of text as it shows, or one character that would not
// show, named by its code point.
type piece struct {
	Text   string
	Unseen bool
}

// pieces splits text an agent chose so that nothing in it stays unseen:
// a direction override, a zero-width character or an unusual space can
// make one name read as another.
func pieces(text string) []piece {
	var out []piece
	start := 0
	for i, r := range text {
		if unicode.IsPrint(r) {
			continue
		}
		if i > start {
			out = append(out, piece{Text: text[start:i]})
		}
		out = append(out, piece{Text: "U+" + strings.ToUpper(strconv.FormatInt(int64(r), 16)), Unseen: true})
		start = i + len(string(r))
	}
	if start < len(text) {
		out = append(out, piece{Text: text[start:]})
	}
	return out
}

// utc takes the two kinds of time the pages hold.
func utc(t any) time.Time {
	if ts, ok := t.(record.Timestamp); ok {
		return time.Time(ts).UTC()
	}
	return t.(time.Time).UTC()
}
