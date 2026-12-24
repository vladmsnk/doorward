package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

// stepCI is a CI server whose triggerBuild works in ten steps, reporting
// each as progress, and stops when its connection closes.
type stepCI struct {
	srv   *httptest.Server
	every time.Duration
	steps atomic.Int64
	// ended gets the time the work ended and whether it was finished.
	ended chan workEnd
}

type workEnd struct {
	at       time.Time
	finished bool
}

const steps = 10

func newStepCI(t *testing.T, every time.Duration) *stepCI {
	ci := &stepCI{every: every, ended: make(chan workEnd, 16)}
	plain := fakeCI(t)
	ci.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &m)
		if m.Method != "tools/call" || m.Params.Name != "triggerBuild" {
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			plain.Config.Handler.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 1; i <= steps; i++ {
			ci.steps.Store(int64(i))
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":1,\"progress\":%d,\"total\":%d}}\n\n", i, steps)
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				ci.ended <- workEnd{time.Now(), false}
				return
			case <-time.After(ci.every):
			}
		}
		fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"built\"}]}}\n\n", m.ID)
		ci.ended <- workEnd{time.Now(), true}
	}))
	t.Cleanup(ci.srv.Close)
	return ci
}

// longCall is one running call as its agent sees it.
type longCall struct {
	events chan string
	done   chan struct{}
	at     time.Time
	text   string
	id     string
}

// long starts a build of run-tests with a token and returns once its
// third step was reported.
func (e *e2e) long(token string) *longCall {
	e.t.Helper()
	c := &longCall{events: make(chan string, 64), done: make(chan struct{})}
	req, _ := http.NewRequest("POST", e.front+"/mcp/ci", strings.NewReader(
		`{"jsonrpc":"2.0","id":"job-7","method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	go func() {
		defer close(c.done)
		defer close(c.events)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			c.text = err.Error()
			return
		}
		defer func() { _ = resp.Body.Close() }()
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			data := sc.Text()
			if rest, ok := strings.CutPrefix(data, "data: "); ok {
				data = rest
			}
			if data == "" || !strings.HasPrefix(data, "{") {
				continue
			}
			var m struct {
				ID     string `json:"id"`
				Method string `json:"method"`
				Result struct {
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"result"`
			}
			_ = json.Unmarshal([]byte(data), &m)
			if m.Method != "" {
				c.events <- m.Method
				continue
			}
			c.at, c.id = time.Now(), m.ID
			for _, p := range m.Result.Content {
				c.text += p.Text
			}
		}
	}()
	for i := 0; i < 3; i++ {
		select {
		case <-c.events:
		case <-c.done:
			e.t.Fatalf("the call ended before its third step: %s", c.text)
		case <-time.After(10 * time.Second):
			e.t.Fatal("no progress")
		}
	}
	return c
}

// wait returns the call's answer.
func (c *longCall) wait(t *testing.T) string {
	t.Helper()
	select {
	case <-c.done:
	case <-time.After(30 * time.Second):
		t.Fatal("the call neither finished nor stopped")
	}
	return c.text
}

func patchJSON(class, rest string) string {
	return fmt.Sprintf(`{"type":"doorward.patch.v1","class":%q,"issued":%q,%s}`, class, time.Now().UTC().Format(time.RFC3339), rest)
}

const buildRule = `{"agent":"deploy-bot","server":"ci","ops":["triggerBuild"],"objects":["run-tests"],"effect":"allow"}`

// arrange confirms the catalog, grants deploy-bot its build and turns
// enforce mode on. It returns the digest of the grant.
func (e *e2e) arrange(grant string) string {
	e.t.Helper()
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	e.waitCatalog()
	e.acceptHere(e.cmd("", "catalog", "draft", "--config", e.config, "--server", "ci", "--profile", "../../profiles/ci.json"))
	e.acceptHere(patchJSON("settings", `"modes":[{"server":"ci","mode":"enforce"}]`))
	digest, _ := e.acceptHere(grant)
	return digest
}

var (
	formToken  = regexp.MustCompile(`name="token" value="([^"]+)"`)
	stopRecord = regexp.MustCompile(`^doorward: stopped \(([a-z_]+)\), record (\d+)$`)
)

// acceptHere signs a patch and submits it on the running gateway's own
// pages. It returns the patch's digest and when it was accepted.
func (e *e2e) acceptHere(patchJSON string) (string, time.Time) {
	e.t.Helper()
	jws := e.cmd(patchJSON, "patch", "sign", "--key", filepath.Join(e.dir, "anna.jwk"))
	resp, err := http.DefaultClient.Do(e.submitForm(jws))
	if err != nil {
		e.t.Fatal(err)
	}
	at := time.Now()
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(page), "accepted") {
		e.t.Fatalf("not accepted here: %d %s", resp.StatusCode, page)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(jws, ".")[1])
	return record.HashOf(payload), at
}

// submitForm fills in the form of the pages for a signed patch.
func (e *e2e) submitForm(jws string) *http.Request {
	e.t.Helper()
	resp, err := http.Get(e.ui + "/proposals")
	if err != nil {
		e.t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	tok := formToken.FindStringSubmatch(string(page))
	if tok == nil {
		e.t.Fatalf("no form token: %s", page)
	}
	req, _ := http.NewRequest("POST", e.ui+"/proposals/submit", strings.NewReader(url.Values{"token": {tok[1]}, "jws": {jws}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.ui)
	return req
}

// journalLine returns the members of one record of the exported journal.
func (e *e2e) journalLine(seq int) map[string]any {
	e.t.Helper()
	lines := strings.Split(strings.TrimSpace(e.cmd("", "export", "--config", e.config)), "\n")
	if seq < 1 || seq > len(lines) {
		e.t.Fatalf("no record %d", seq)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(lines[seq-1]), &m); err != nil {
		e.t.Fatal(err)
	}
	return m
}

// mustStop checks that the call was stopped within limit of a withdrawal,
// at the tool server and at the agent, and returns its stop record.
func (e *e2e) mustStop(ci *stepCI, c *longCall, withdrawn time.Time, limit time.Duration) map[string]any {
	e.t.Helper()
	return e.mustStopFor(ci, c, withdrawn, limit, "insufficient_authorization")
}

func (e *e2e) mustStopFor(ci *stepCI, c *longCall, withdrawn time.Time, limit time.Duration, why string) map[string]any {
	e.t.Helper()
	var end workEnd
	select {
	case end = <-ci.ended:
	case <-time.After(30 * time.Second):
		e.t.Fatal("the tool server's work never ended")
	}
	text := c.wait(e.t)
	if end.finished {
		e.t.Fatalf("access was withdrawn after step 3, and the tool server did all %d steps; the agent got %q", ci.steps.Load(), text)
	}
	e.t.Logf("stopped at the tool server after %v, answered after %v, at step %d", end.at.Sub(withdrawn).Round(time.Millisecond), c.at.Sub(withdrawn).Round(time.Millisecond), ci.steps.Load())
	if d := end.at.Sub(withdrawn); d > limit {
		e.t.Errorf("stopped %v after the withdrawal, more than %v", d, limit)
	}
	m := stopRecord.FindStringSubmatch(text)
	if m == nil || c.id != "job-7" || m[1] != why {
		e.t.Fatalf("the agent's answer does not name a stop record for its request: id %q, %q", c.id, text)
	}
	seq, _ := strconv.Atoi(m[2])
	rec := e.journalLine(seq)
	if rec["kind"] != "stop" || rec["action"] != "stopped" {
		e.t.Fatalf("record %d is not a stop: %v", seq, rec)
	}
	e.t.Logf("by its record: %v ms after the withdrawal, cancel %v, answer %v with %v messages", rec["ms"], rec["cancel"], rec["answer"], rec["messages"])
	return rec
}

// mustFinish checks that the call ran to its end with its real answer.
func (e *e2e) mustFinish(ci *stepCI, c *longCall) {
	e.t.Helper()
	if text := c.wait(e.t); text != "built" || ci.steps.Load() != steps {
		e.t.Fatalf("a legitimate call was cut: %q after step %d", text, ci.steps.Load())
	}
}

const denyBuild = `"rules":[{"agent":"deploy-bot","server":"ci","ops":["triggerBuild"],"effect":"deny"}]`

func TestA1DenyStopsARunningCall(t *testing.T) {
	ci := newStepCI(t, 200*time.Millisecond)
	e := startOn(t, newIDP(t), ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	c := e.long(e.token("deploy-bot", "ci", time.Hour))
	_, at := e.acceptHere(patchJSON("narrow", denyBuild))
	rec := e.mustStop(ci, c, at, time.Second)
	if rec["cause"] != "patch" || rec["reason"] != "denied_by_rule" {
		t.Fatalf("%v", rec)
	}
}

func TestA2RevokeStopsARunningCall(t *testing.T) {
	ci := newStepCI(t, 200*time.Millisecond)
	e := startOn(t, newIDP(t), ci.srv)
	grant := e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	c := e.long(e.token("deploy-bot", "ci", time.Hour))
	_, at := e.acceptHere(patchJSON("revoke", fmt.Sprintf(`"revoke":%q`, grant)))
	rec := e.mustStop(ci, c, at, time.Second)
	if rec["cause"] != "patch" || rec["reason"] != "not_allowed" {
		t.Fatalf("%v", rec)
	}
}

// unrelated is a patch about another agent: it makes the gateway check
// its running calls without withdrawing anything from them.
func unrelated() string {
	return patchJSON("narrow", `"rules":[{"agent":"support-bot","server":"ci","ops":["*"],"effect":"deny"}]`)
}

func TestA5TokenExpiryDoesNotStopACall(t *testing.T) {
	ci := newStepCI(t, 400*time.Millisecond)
	e := startOn(t, newIDP(t), ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	// Three seconds before the verifier's leeway of 60 s ends.
	c := e.long(e.token("deploy-bot", "ci", -57*time.Second))
	time.Sleep(2 * time.Second)
	e.acceptHere(unrelated())
	e.mustFinish(ci, c)
}

func TestA6GrantExpiryDoesNotStopACall(t *testing.T) {
	ci := newStepCI(t, 500*time.Millisecond)
	e := startOn(t, newIDP(t), ci.srv)
	e.arrange(unrelated())
	until := time.Now().UTC().Add(4 * time.Second).Truncate(time.Second)
	e.acceptHere(patchJSON("widen", fmt.Sprintf(`"expires":%q,"rules":[%s]`, until.Format(time.RFC3339), buildRule)))
	c := e.long(e.token("deploy-bot", "ci", time.Hour))
	time.Sleep(time.Until(until) + 100*time.Millisecond)
	select {
	case <-c.done:
		t.Fatal("the call ended before the grant expired: the test proves nothing")
	default:
	}
	e.acceptHere(patchJSON("widen", `"rules":[{"agent":"support-bot","server":"ci","ops":["getJobs"],"effect":"allow"}]`))
	e.mustFinish(ci, c)
	if _, body := e.call("deploy-bot", `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`); !strings.Contains(body, "not_allowed") {
		t.Fatalf("the grant expired, the next call must be refused: %s", body)
	}
}
