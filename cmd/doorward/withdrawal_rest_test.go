package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestStoppedBetweenItsConnections (W-1): an agent of MCP 2025-11-25
// fetches the answer of a long build in parts. The deny ends the build
// while it is fetched, and one that nobody fetches at the time.
func TestStoppedBetweenItsConnections(t *testing.T) {
	cancels, left := make(chan string, 4), make(chan time.Time, 4)
	plain := fakeCI(t)
	ci := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.Contains(string(body), "notifications/cancelled"):
			w.WriteHeader(http.StatusAccepted)
			cancels <- string(body)
		case strings.Contains(string(body), "triggerBuild") && strings.Contains(string(body), "tools/call"):
			w.Header().Set("Content-Type", "text/event-stream")
			primed := "id: one-1\nretry: 10\ndata: \n\n"
			if r.Header.Get("Mcp-Session-Id") == "two" {
				primed = strings.Replace(primed, "one", "two", 1)
			}
			fmt.Fprint(w, primed)
		case r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			left <- time.Now()
		default:
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			plain.Config.Handler.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(ci.Close)
	e := startOn(t, newIDP(t), ci)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	token := e.token("deploy-bot", "ci", time.Hour)
	ask := func(method, session, last, body string) *http.Response {
		req, _ := http.NewRequest(method, e.front+"/mcp/ci", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		req.Header.Set("Mcp-Session-Id", session)
		if last != "" {
			req.Header.Set("Last-Event-ID", last)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	for _, session := range []string{"one", "two"} {
		b, _ := io.ReadAll(ask("POST", session, "", `{"jsonrpc":"2.0","id":"job-`+session+`","method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`).Body)
		if string(b) != "id: "+session+"-1\nretry: 10\ndata: \n\n" {
			t.Fatalf("%q", b)
		}
	}
	rest := ask("GET", "one", "one-1", "")
	_, at := e.acceptHere(patchJSON("narrow", denyBuild))
	select {
	case x := <-left:
		if x.Sub(at) > time.Second {
			t.Errorf("the connection closed %v after the deny", x.Sub(at))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the answer is still being fetched")
	}
	if b, err := io.ReadAll(rest.Body); err != nil || !strings.Contains(string(b), `"id":"job-one"`) || !strings.Contains(string(b), "doorward: stopped") {
		t.Errorf("%v %s", err, b)
	}
	told := ""
	for range 2 {
		select {
		case c := <-cancels:
			told += c
		case <-time.After(10 * time.Second):
			t.Fatalf("the tool server was told only %s", told)
		}
	}
	if !strings.Contains(told, `"requestId":"job-one"`) || !strings.Contains(told, `"requestId":"job-two"`) {
		t.Errorf("told %s", told)
	}
	eventually(t, 5*time.Second, "two stop records", func() bool { return len(e.stops()) == 2 })
	how := map[string]bool{}
	for _, s := range e.stops() {
		how[s.Connection+" "+s.Cancel] = true
	}
	if !how["closed sent"] || !how["not_open sent"] {
		t.Errorf("%v", how)
	}
	if resp := ask("GET", "two", "two-1", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("the rest of the stopped answer: %d", resp.StatusCode)
	}
	e.checkJournal()
}
