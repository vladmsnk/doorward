package httpgw

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type rules struct{ s *policy.State }

func (r rules) Current() *policy.State { return r.s }
func (r rules) Err() error             { return nil }

type seen struct {
	mu      sync.Mutex
	body    []byte
	headers http.Header
	n       int
}

func upstream(t *testing.T, s *seen) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.body, s.headers, s.n = b, r.Header.Clone(), s.n+1
		s.mu.Unlock()
		if bytes.Contains(b, []byte(`"tools/list"`)) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Mcp-Session-Id", "s-1")
			fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"tools\":[{\"name\":\"getJobs\",\"inputSchema\":{}}]}}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Connection", "X-Secret-Hop")
		w.Header().Set("X-Secret-Hop", "1")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

type rig struct {
	front *httptest.Server
	store *memstore.Store
	state *policy.State
	seen  *seen
}

func setup(t *testing.T, issuer bool) rig {
	t.Helper()
	s := &seen{}
	up := upstream(t, s)
	store := &memstore.Store{}
	j := journal.New(store, time.Now)
	cat, _ := catalog.Load(context.Background(), j)
	state := policy.Genesis()
	var verifier gateway.Verifier
	cfg := Config{PublicURL: "https://gw.example", Client: http.DefaultClient, Now: time.Now}
	if issuer {
		verifier = denyAll{}
		cfg.Issuer = "https://idp.example"
	}
	n := 0
	gw := gateway.New(j, cat, rules{state}, verifier, time.Now, func() string { n++; return fmt.Sprintf("%016x", n) })
	u, _ := url.Parse(up.URL + "/mcp")
	cfg.Servers = map[string]Server{"ci": {Upstream: u, Credential: "Bearer upstream-secret"}, "doorward": {Upstream: u, Internal: "inner"}}
	front := httptest.NewServer(New(gw, cfg))
	t.Cleanup(front.Close)
	return rig{front: front, store: store, state: state, seen: s}
}

type denyAll struct{}

func (denyAll) Verify(context.Context, string, string) (identity.Claims, error) {
	return identity.Claims{}, identity.ErrSignature
}

func post(t *testing.T, url, body string, h map[string]string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestForwardsExactBytesAndHeaders(t *testing.T) {
	r := setup(t, false)
	body := "{ \"jsonrpc\" : \"2.0\",\"id\":1,\n\"method\":\"tools/call\",\"params\":{\"name\":\"getJobs\",\"arguments\":{\"x\":1.50}}}"
	resp := post(t, r.front.URL+"/mcp/ci?a=b", body, map[string]string{"Authorization": "Bearer agent-token", InternalHeader: "spoofed", "Mcp-Session-Id": "s-9"})
	if resp.StatusCode != 200 || resp.Header.Get("X-Secret-Hop") != "" {
		t.Fatalf("status %d, hop header %q", resp.StatusCode, resp.Header.Get("X-Secret-Hop"))
	}
	if string(r.seen.body) != body {
		t.Fatalf("body changed (I-8): %q", r.seen.body)
	}
	if r.seen.headers.Get("Authorization") != "Bearer agent-token" {
		t.Fatalf("observe must pass the agent's Authorization (I-10): %q", r.seen.headers.Get("Authorization"))
	}
	if r.seen.headers.Get(InternalHeader) != "" || r.seen.headers.Get("Mcp-Session-Id") != "s-9" {
		t.Fatal("internal header passed or session header lost")
	}
	post(t, r.front.URL+"/mcp/doorward", body, nil)
	if r.seen.headers.Get(InternalHeader) != "inner" {
		t.Fatal("internal server did not get its header")
	}
}

func TestUnknownServerIsNotForwarded(t *testing.T) {
	r := setup(t, false)
	resp := post(t, r.front.URL+"/mcp/elsewhere", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil)
	if resp.StatusCode != 404 || r.seen.n != 0 || len(r.store.Lines()) != 0 {
		t.Fatalf("status %d, forwarded %d, records %d (P-2)", resp.StatusCode, r.seen.n, len(r.store.Lines()))
	}
}

func TestEnforceInjectsCredentialAndRefuses(t *testing.T) {
	r := setup(t, false)
	r.state.Modes["ci"] = policy.Enforce
	resp := post(t, r.front.URL+"/mcp/ci", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"getJobs"}}`, map[string]string{"Authorization": "Bearer agent-token"})
	out, _ := io.ReadAll(resp.Body)
	if r.seen.n != 0 || !strings.Contains(string(out), "not_allowed") {
		t.Fatalf("denied call forwarded or wrong refusal: %s", out)
	}
	post(t, r.front.URL+"/mcp/ci", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, map[string]string{"Authorization": "Bearer agent-token"})
	if r.seen.headers.Get("Authorization") != "Bearer upstream-secret" {
		t.Fatalf("enforce must replace the agent's token: %q", r.seen.headers.Get("Authorization"))
	}
	for _, l := range r.store.Lines() {
		if bytes.Contains(l, []byte("upstream-secret")) || bytes.Contains(l, []byte("agent-token")) {
			t.Fatal("a credential reached a record (I-10)")
		}
	}
}

func TestUnauthenticatedGets401AndMetadata(t *testing.T) {
	r := setup(t, true)
	resp := post(t, r.front.URL+"/mcp/ci", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, map[string]string{"Authorization": "Bearer bad"})
	want := `Bearer resource_metadata="https://gw.example/.well-known/oauth-protected-resource/mcp/ci", error="invalid_token"`
	if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != want || r.seen.n != 0 {
		t.Fatalf("%d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	m, err := http.Get(r.front.URL + "/.well-known/oauth-protected-resource/mcp/ci")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Body.Close() }()
	var doc map[string]any
	_ = json.NewDecoder(m.Body).Decode(&doc)
	if doc["resource"] != "https://gw.example/mcp/ci" || fmt.Sprint(doc["authorization_servers"]) != "[https://idp.example]" {
		t.Fatalf("%v", doc)
	}
}

func TestToolListFromEventStreamUpdatesCatalog(t *testing.T) {
	r := setup(t, false)
	resp := post(t, r.front.URL+"/mcp/ci", `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, nil)
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "getJobs") {
		t.Fatalf("answer not streamed: %q", b)
	}
	kinds := map[string]int{}
	for i := 0; i < 100 && kinds[record.KindOutcome] == 0; i++ {
		time.Sleep(10 * time.Millisecond)
		kinds = map[string]int{}
		for _, l := range r.store.Lines() {
			h, _ := record.Decode(l)
			kinds[h.Kind]++
		}
	}
	if kinds[record.KindCatalog] != 1 || kinds[record.KindOutcome] != 1 || kinds[record.KindDecision] != 1 {
		t.Fatalf("%v", kinds)
	}
}

func TestOversizedBodyIsForwardedWhole(t *testing.T) {
	r := setup(t, false)
	big := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"blob":"` + strings.Repeat("a", 5<<20) + `"}}}`
	post(t, r.front.URL+"/mcp/ci", big, nil)
	if len(r.seen.body) != len(big) {
		t.Fatalf("forwarded %d of %d bytes", len(r.seen.body), len(big))
	}
	var d record.Decision
	_ = record.DecodeAs(r.store.Lines()[0], &d)
	if d.Unreadable != "too_large" {
		t.Fatalf("%+v", d)
	}
}

func TestUpstreamDown(t *testing.T) {
	r := setup(t, false)
	r.front.Config.Handler.(*Handler).cfg.Servers["ci"] = Server{Upstream: &url.URL{Scheme: "http", Host: "127.0.0.1:1"}}
	resp := post(t, r.front.URL+"/mcp/ci", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil)
	var o record.Outcome
	lines := r.store.Lines()
	for i := 0; i < 100 && len(lines) < 2; i++ {
		time.Sleep(10 * time.Millisecond)
		lines = r.store.Lines()
	}
	if resp.StatusCode != 502 || record.DecodeAs(lines[len(lines)-1], &o) != nil || o.Status != "unknown" {
		t.Fatalf("%d %+v", resp.StatusCode, o)
	}
}

func TestCaseVariantSmuggleIsRefused(t *testing.T) {
	r := setup(t, false)
	r.state.Modes["ci"] = policy.Enforce
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":2,"method":"ping","Method":"tools/call","params":{"name":"journal_recent","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"result":{},"Method":"tools/call","params":{"name":"x"}}`,
	} {
		resp := post(t, r.front.URL+"/mcp/ci", body, nil)
		if resp.StatusCode != 400 || r.seen.n != 0 {
			t.Fatalf("%s: status %d, forwarded %d", body, resp.StatusCode, r.seen.n)
		}
	}
}

func TestScopesAreAdvertised(t *testing.T) {
	h := New(nil, Config{PublicURL: "https://gw.example", Issuer: "https://idp",
		Servers: map[string]Server{"ci": {Scopes: []string{"mcp:ci", "offline"}}, "crm": {}}})
	for server, want := range map[string][2]string{
		"ci":  {`, scope="mcp:ci offline"`, `"scopes_supported":["mcp:ci","offline"]`},
		"crm": {`mcp/crm"`, `"resource":"https://gw.example/mcp/crm"`},
	} {
		w := httptest.NewRecorder()
		h.refuse(w, server, gateway.Request{}, gateway.Verdict{Unauthenticated: true})
		if got := w.Header().Get("WWW-Authenticate"); w.Code != 401 || !strings.HasSuffix(got, want[0]) {
			t.Errorf("%s: %d %s", server, w.Code, got)
		}
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/oauth-protected-resource/mcp/"+server, nil))
		if body := w.Body.String(); !strings.Contains(body, want[1]) || strings.Contains(body, "scopes") != (server == "ci") {
			t.Errorf("%s: %s", server, body)
		}
	}
}
