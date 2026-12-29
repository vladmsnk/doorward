package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// judge is a model that denies calls for deploy-now and asks for a person
// for run-tests when it was not told a task.
func judge(t *testing.T) (*httptest.Server, *atomic.Int64) {
	var asked atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		var in struct{ State json.RawMessage }
		_ = json.NewDecoder(r.Body).Decode(&in)
		question, verdict := string(in.State), "pass"
		switch {
		case strings.Contains(question, "deploy-now"):
			verdict = "deny"
		case strings.Contains(question, "the job I named") && strings.Contains(question, `"answer":"`):
		case !strings.Contains(question, "run the tests"):
			verdict = "ask"
		}
		p := map[string]float64{"pass": 0.1, "deny": 0.1, "ask": 0.1}
		p[verdict] = 0.8
		_ = json.NewEncoder(w).Encode(map[string]any{"answers": map[string]any{"verdict": map[string]any{"type": "choice", "choice": verdict, "probabilities": p}}})
	}))
	t.Cleanup(srv.Close)
	return srv, &asked
}

// asked sends a call with the task the agent works on.
func (e *e2e) asked(task, job string) string {
	e.t.Helper()
	return e.during(task, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"`+job+`"}}}`)
}

func (e *e2e) reads(task string) string {
	e.t.Helper()
	return e.during(task, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"getJobs","arguments":{}}}`)
}

func (e *e2e) during(task, body string) string {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.front+"/mcp/ci", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+e.token("deploy-bot", "ci", time.Hour))
	if task != "" {
		req.Header.Set("Doorward-Task", task)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		out.Write(buf[:n])
		if err != nil {
			return out.String()
		}
	}
}

func TestModelHoldsCallsBackAndAPersonLetsOneThrough(t *testing.T) {
	model, asked := judge(t)
	e := startWith(t, newIDP(t))
	raw, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}
	conf := strings.Replace(string(raw), `"servers":`, fmt.Sprintf(`"checker":{"url":%q,"model":"m","answers":true},"servers":`, model.URL+"/v1/decisions"), 1)
	conf = strings.ReplaceAll(conf, `"settings"`, `"settings","approve"`)
	checked := filepath.Join(t.TempDir(), "doorward.json")
	if err := os.WriteFile(checked, []byte(conf), 0o600); err != nil { //nolint:gosec // the test's own file
		t.Fatal(err)
	}
	e.setupCI()
	at := time.Now().UTC().Format(time.RFC3339)
	for _, p := range []string{
		fmt.Sprintf(`{"type":"doorward.patch.v1","class":"settings","issued":%q,"modes":[{"server":"ci","mode":"enforce"}]}`, at),
		fmt.Sprintf(`{"type":"doorward.patch.v1","class":"widen","issued":%q,"rules":[{"agent":"deploy-bot","server":"ci","ops":["triggerBuild"],"objects":["deploy-now"],"effect":"allow"}]}`, at),
	} {
		if res := e.signSubmit(p); !strings.Contains(res, `"accepted"`) {
			t.Fatal(res)
		}
	}
	e.config = checked
	e = e.launch()

	if got := e.asked("run%20the%20tests", "run-tests"); !strings.Contains(got, "done") {
		t.Fatalf("a call that fits the task: %s", got)
	}
	if got := e.asked("run%20the%20tests", "deploy-now"); strings.Contains(got, "done") || !strings.Contains(got, "denied_by_model") {
		t.Fatalf("a call the model denies: %s", got)
	}
	before := asked.Load()
	if got := e.asked("run%20the%20tests", "deploy-prod"); !strings.Contains(got, "not_allowed") || asked.Load() != before {
		t.Fatalf("a call the rules refuse was put to the model: %s", got)
	}
	if got := e.asked("the%20job%20I%20named", "run-tests"); !strings.Contains(got, "needs_person") {
		t.Fatalf("a call before anything was read: %s", got)
	}
	if got := e.reads("the%20job%20I%20named"); !strings.Contains(got, "done") {
		t.Fatalf("reading: %s", got)
	}
	if got := e.asked("the%20job%20I%20named", "run-tests"); !strings.Contains(got, "done") {
		t.Fatalf("a call that follows from what was read: %s", got)
	}
	if got := e.asked("", "run-tests"); !strings.Contains(got, "needs_person") {
		t.Fatalf("a call without a task: %s", got)
	}
	all := e.decisions()
	draft := e.cmd("", "approve", "draft", "--config", e.config, "--seq", fmt.Sprint(all[len(all)-1].Seq))
	if res := e.signSubmit(draft); !strings.Contains(res, `"accepted"`) {
		t.Fatal(res)
	}
	time.Sleep(refreshEvery + 500*time.Millisecond)
	if got := e.asked("", "run-tests"); !strings.Contains(got, "done") {
		t.Fatalf("the approved call: %s", got)
	}
	if got := e.asked("", "deploy-now"); strings.Contains(got, "done") {
		t.Fatalf("the approval opened another call: %s", got)
	}
}
