package httpgw

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

const buildNumbered = `{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"build","arguments":{}}}`

// TestA9CancelPerVersion: the tool server hears which request to stop, in
// the session it belongs to, exactly when its MCP version needs that.
func TestA9CancelPerVersion(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string]string
		request string
		status  int
		cancel  string
		id      string
	}{
		{"2025-06-18", map[string]string{"MCP-Protocol-Version": "2025-06-18", "Mcp-Session-Id": "s-1"}, buildCall, 202, record.CancelSent, `"a-1"`},
		{"2025-11-25", map[string]string{"MCP-Protocol-Version": "2025-11-25", "Mcp-Session-Id": "s-1"}, buildNumbered, 202, record.CancelSent, `9007199254740993`},
		{"no version named", nil, buildCall, 202, record.CancelSent, `"a-1"`},
		{"not a version", map[string]string{"MCP-Protocol-Version": "zzz"}, buildCall, 202, record.CancelSent, `"a-1"`},
		{"2026-07-28", map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "build"}, buildCall, 202, record.CancelNotNeeded, ""},
		{"a later version", map[string]string{"MCP-Protocol-Version": "2027-01-15"}, buildCall, 202, record.CancelNotNeeded, ""},
		{"2026-07-28 claimed in a session", map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Session-Id": "s-1"}, buildCall, 202, record.CancelSent, `"a-1"`},
		{"the server refuses the cancel", map[string]string{"MCP-Protocol-Version": "2025-11-25", "Mcp-Session-Id": "s-1"}, buildCall, 404, record.CancelFailed, `"a-1"`},
	}
	for _, x := range cases {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			g := stopSetup(t, nil)
			g.cancelStatus = x.status
			go func() { <-g.reached; g.withdraw() }()
			h := map[string]string{"Authorization": "Bearer t"}
			for k, v := range x.headers {
				h[k] = v
			}
			resp := post(t, g.front.URL+"/mcp/ci", x.request, h)
			_, _ = io.ReadAll(resp.Body)
			if s := g.stop(t); s.Cancel != x.cancel {
				t.Errorf("record says %q, want %q", s.Cancel, x.cancel)
			}
			if x.id == "" {
				if len(g.cancels) != 0 {
					t.Fatalf("a cancel was sent: %s", (<-g.cancels).body)
				}
				return
			}
			if len(g.cancels) != 1 {
				t.Fatalf("%d cancels", len(g.cancels))
			}
			c := <-g.cancels
			want := `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"reason":"access withdrawn","requestId":` + x.id + `}}`
			if c.body != want {
				t.Errorf("sent %s\nwant %s", c.body, want)
			}
			if c.header.Get("Mcp-Session-Id") != h["Mcp-Session-Id"] || c.header.Get("Mcp-Protocol-Version") != h["MCP-Protocol-Version"] ||
				c.header.Get("Authorization") != "Bearer upstream-secret" || c.header.Get("Content-Type") != "application/json" || c.header.Get("Mcp-Name") != "" {
				t.Errorf("headers %v", c.header)
			}
		})
	}
}

// TestInitializeIsNeverCancelled: MCP forbids it.
func TestInitializeIsNeverCancelled(t *testing.T) {
	for body, want := range map[string]bool{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`: false,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`:     false,
		`{"jsonrpc":"2.0","id":1,"result":{}}`:                       false,
		`{`:                                                          false,
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{}}`:       true,
		`{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{}}`: true,
	} {
		if got := needsCancel(read(body), http.Header{}); got != want {
			t.Errorf("%s: %v", body, got)
		}
	}
}

// TestASilentToolServerDelaysTheStopLittle (F-16): it takes the cancel and
// never answers.
func TestASilentToolServerDelaysTheStopLittle(t *testing.T) {
	g := stopSetup(t, nil)
	g.cancelStatus = 0
	go func() { <-g.reached; g.withdraw() }()
	at := time.Now()
	resp := post(t, g.front.URL+"/mcp/ci", buildCall, map[string]string{"Authorization": "Bearer t"})
	body, _ := io.ReadAll(resp.Body)
	s := g.stop(t)
	if d := time.Since(at); d > 3*time.Second || s.Cancel != record.CancelFailed || s.MS > 1000 {
		t.Errorf("after %v: %+v", d, s)
	}
	if !strings.Contains(string(body), "stopped") {
		t.Errorf("%s", body)
	}
}

// TestCancelFollowsNoRedirect: the credential stays with its server.
func TestCancelFollowsNoRedirect(t *testing.T) {
	var leaked http.Header
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { leaked = r.Header.Clone() }))
	defer other.Close()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer up.Close()
	req, _ := http.NewRequest("POST", up.URL, nil)
	req.Header.Set("X-Api-Key", "secret")
	if got := cancelMessage(context.Background(), http.DefaultClient, req, message.Cancelled(read(buildCall))); got != record.CancelFailed || leaked != nil {
		t.Errorf("%s, another server got %v", got, leaked)
	}
}
