// Package webui serves the audit and signing pages (spec/audit-ui.md).
// html/template escapes every string an agent, server or model controls
// (P-3).
package webui

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/vladmsnk/doorward/internal/app/audit"
)

//go:embed assets
var assets embed.FS

type Handler struct {
	a        *audit.Audit
	password string
	token    string
	pages    map[string]*template.Template
	mux      *http.ServeMux
}

var pageNames = []string{"overview", "running", "withdrawals", "withdrawal", "calls", "record", "catalog", "rules", "proposals", "verify", "problem"}

func New(a *audit.Audit, password string) (*Handler, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	h := &Handler{a: a, password: password, token: hex.EncodeToString(b), pages: map[string]*template.Template{}, mux: http.NewServeMux()}
	funcs := template.FuncMap{"short": func(s string) string {
		if len(s) > 12 {
			return s[:12]
		}
		return s
	}, "join": strings.Join}
	for _, name := range pageNames {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(assets, "assets/layout.html", "assets/"+name+".html")
		if err != nil {
			return nil, err
		}
		h.pages[name] = t
	}
	h.mux.HandleFunc("GET /{$}", h.overview)
	h.mux.HandleFunc("GET /running", h.running)
	h.mux.HandleFunc("GET /withdrawals", h.withdrawals)
	h.mux.HandleFunc("GET /withdrawals/{seq}", h.withdrawal)
	h.mux.HandleFunc("GET /calls", h.calls)
	h.mux.HandleFunc("GET /record/{seq}", h.record)
	h.mux.HandleFunc("GET /catalog", h.catalog)
	h.mux.HandleFunc("GET /rules", h.rules)
	h.mux.HandleFunc("GET /proposals", h.proposals)
	h.mux.HandleFunc("POST /proposals/submit", h.submit)
	h.mux.HandleFunc("GET /verify", h.verify)
	h.mux.HandleFunc("GET /export", h.export)
	static, err := fs.Sub(assets, "assets")
	if err != nil {
		return nil, err
	}
	h.mux.Handle("GET /style.css", http.FileServerFS(static))
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	if h.password != "" {
		_, pass, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(pass), []byte(h.password)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="doorward"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) render(w http.ResponseWriter, page string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["Page"], data["Token"] = page, h.token
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.pages[page].Execute(w, data); err != nil {
		http.Error(w, "page error", http.StatusInternalServerError)
	}
}

func (h *Handler) problem(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	h.render(w, "problem", map[string]any{"Message": msg})
}

func (h *Handler) overview(w http.ResponseWriter, r *http.Request) {
	usage, err := h.a.Overview(r.Context())
	if err != nil {
		h.problem(w, 500, "The journal could not be read.")
		return
	}
	h.render(w, "overview", map[string]any{"Usage": usage})
}

func (h *Handler) running(w http.ResponseWriter, _ *http.Request) {
	h.render(w, "running", map[string]any{"Running": h.a.Running()})
}

func (h *Handler) withdrawals(w http.ResponseWriter, r *http.Request) {
	list, err := h.a.Withdrawals(r.Context())
	if err != nil {
		h.problem(w, 500, "The journal could not be read.")
		return
	}
	h.render(w, "withdrawals", map[string]any{"Withdrawals": list})
}

func (h *Handler) withdrawal(w http.ResponseWriter, r *http.Request) {
	seq, _ := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	x, err := h.a.Withdrawal(r.Context(), seq)
	if errors.Is(err, audit.ErrNotWithdrawal) {
		h.problem(w, 404, "This record withdrew nothing.")
		return
	}
	if err != nil {
		h.problem(w, 500, "The journal could not be read.")
		return
	}
	h.render(w, "withdrawal", map[string]any{"W": x})
}

func (h *Handler) calls(w http.ResponseWriter, r *http.Request) {
	calls, err := h.a.Calls(r.Context(), 500)
	if err != nil {
		h.problem(w, 500, "The journal could not be read.")
		return
	}
	h.render(w, "calls", map[string]any{"Calls": calls})
}

func (h *Handler) record(w http.ResponseWriter, r *http.Request) {
	seq, err := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	if err != nil || seq < 1 {
		h.problem(w, 404, "No such record.")
		return
	}
	pretty, head, err := h.a.Record(r.Context(), seq)
	if err != nil {
		h.problem(w, 404, "No such record.")
		return
	}
	h.render(w, "record", map[string]any{"Head": head, "Pretty": pretty})
}

func (h *Handler) catalog(w http.ResponseWriter, _ *http.Request) {
	h.render(w, "catalog", map[string]any{"Ops": h.a.Catalog()})
}

func (h *Handler) rules(w http.ResponseWriter, _ *http.Request) {
	version, rules, modes := h.a.Rules()
	h.render(w, "rules", map[string]any{"Version": version, "Rules": rules, "Modes": modes})
}

func (h *Handler) proposals(w http.ResponseWriter, r *http.Request) {
	list, err := h.a.Proposals(r.Context())
	if err != nil {
		h.problem(w, 500, "Proposals could not be read.")
		return
	}
	h.render(w, "proposals", map[string]any{"Proposals": list})
}

// sameOrigin refuses a form posted from another site.
func sameOrigin(r *http.Request) bool {
	src := r.Header.Get("Origin")
	if src == "" {
		src = r.Header.Get("Referer")
	}
	u, err := url.Parse(src)
	return err == nil && u.Host == r.Host
}

func (h *Handler) submit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil || !sameOrigin(r) ||
		subtle.ConstantTimeCompare([]byte(r.PostFormValue("token")), []byte(h.token)) != 1 {
		h.problem(w, 403, "The form was not sent from this page. Reload it and try again.")
		return
	}
	res, err := h.a.Submit(r.Context(), r.PostFormValue("jws"))
	if err != nil {
		h.problem(w, 500, "The patch could not be recorded: the journal is unavailable.")
		return
	}
	list, _ := h.a.Proposals(r.Context())
	h.render(w, "proposals", map[string]any{"Proposals": list, "Result": res})
}

func (h *Handler) verify(w http.ResponseWriter, r *http.Request) {
	n, err := h.a.Verify(r.Context())
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	h.render(w, "verify", map[string]any{"Count": n, "Failure": msg})
}

func (h *Handler) export(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="doorward-journal.jsonl"`)
	if err := h.a.Export(r.Context(), w); err != nil {
		// The status may be sent already: only a broken connection says
		// that the file is cut short.
		panic(http.ErrAbortHandler)
	}
}
