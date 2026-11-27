package toolserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/adapter/httpgw"
	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	"github.com/vladmsnk/doorward/internal/app/rules"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type props struct{ m []rules.Proposal }

func (p *props) Save(_ context.Context, x rules.Proposal) error { p.m = append(p.m, x); return nil }
func (p *props) Get(context.Context, string) (rules.Proposal, error) {
	return rules.Proposal{}, errors.New("no")
}
func (p *props) List(context.Context) ([]rules.Proposal, error)  { return p.m, nil }
func (p *props) SetStatus(context.Context, string, string) error { return nil }

func setup(t *testing.T) *httptest.Server {
	t.Helper()
	now := func() time.Time { return time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC) }
	j := journal.New(&memstore.Store{}, now)
	ctx := context.Background()
	cat, _ := catalog.Load(ctx, j)
	pr := &props{}
	r, err := rules.Load(ctx, j, cat, pr, rules.Config{Servers: []string{"jenkins"}, ProposalTTL: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		_ = j.Append(ctx, &record.Decision{Attempt: "a", Server: "jenkins", Method: "tools/call", Op: "getJobs", Tier: "read", Readable: true,
			Actor: record.Actor{Agent: "deploy-bot"}, Rules: r.Current().Version, Effect: "deny", Reason: "not_allowed", Forwarded: true})
	}
	srv := httptest.NewServer(New(j, r, pr, time.Hour, now, "inner", "test"))
	t.Cleanup(srv.Close)
	return srv
}

func call(t *testing.T, srv *httptest.Server, secret, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", srv.URL, strings.NewReader(body))
	if secret != "" {
		req.Header.Set(httpgw.InternalHeader, secret)
	}
	req.Header.Set(httpgw.AgentHeader, "guardian")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

func structured(out map[string]any) map[string]any {
	return out["result"].(map[string]any)["structuredContent"].(map[string]any)
}

func TestOnlyThroughTheGateway(t *testing.T) {
	srv := setup(t)
	for _, secret := range []string{"", "wrong"} {
		if code, _ := call(t, srv, secret, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); code != 403 {
			t.Fatalf("%q: %d", secret, code)
		}
	}
}

func TestTools(t *testing.T) {
	srv := setup(t)
	_, out := call(t, srv, "inner", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if n := len(out["result"].(map[string]any)["tools"].([]any)); n != 4 {
		t.Fatalf("%d tools", n)
	}
	_, out = call(t, srv, "inner", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"journal_recent","arguments":{"limit":5}}}`)
	page := structured(out)
	if len(page["records"].([]any)) != 5 || page["more"] != true || page["last_seq"].(float64) != 6 {
		t.Fatalf("%v", page)
	}
	_, out = call(t, srv, "inner", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"journal_recent","arguments":{"after":6}}}`)
	if page := structured(out); len(page["records"].([]any)) != 2 || page["more"] != false {
		t.Fatalf("%v", page)
	}
	body := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"propose_patch","arguments":{"patch":{"type":"doorward.patch.v1","class":"widen","issued":"2026-11-26T12:00:00Z","rules":[{"agent":"guardian","server":"jenkins","ops":["*"],"effect":"allow"}]}}}}`
	_, out = call(t, srv, "inner", body)
	if res := structured(out); res["status"] != "refused" || !strings.Contains(strings.Join(toStrings(res["problems"]), ","), "guardian_widens") {
		t.Fatalf("a proposal through the tool server may not widen (R-7): %v", res)
	}
	_, out = call(t, srv, "inner", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nope"}}`)
	if out["result"].(map[string]any)["isError"] != true {
		t.Fatal("unknown tool")
	}
	if code, _ := call(t, srv, "inner", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); code != 202 {
		t.Fatal(code)
	}
	if code, _ := call(t, srv, "inner", `{"jsonrpc":"2.0","id":6,"method":"ping","x":1,"x":2}`); code != 400 {
		t.Fatal("duplicate member accepted")
	}
}

func toStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}
