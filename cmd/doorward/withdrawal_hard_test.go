package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

// sql runs a statement on the journal's database, beside doorward.
func (e *e2e) sql(statement string) {
	e.t.Helper()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, e.dsn)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = c.Close(ctx) }()
	if _, err := c.Exec(ctx, statement); err != nil {
		e.t.Fatal(err)
	}
}

// checkJournal runs both verifiers over the whole journal.
func (e *e2e) checkJournal() {
	e.t.Helper()
	if out := e.cmd("", "verify", "--config", e.config); !strings.HasPrefix(out, "ok: ") {
		e.t.Error(out)
	}
	cmd := exec.Command("go", "run", ".", "--keys", e.config, "-") //nolint:gosec // our own verifier and configuration
	cmd.Dir = "../../verify"
	cmd.Stdin = strings.NewReader(e.cmd("", "export", "--config", e.config))
	out, err := cmd.CombinedOutput()
	if err != nil {
		e.t.Errorf("independent verifier: %v: %s", err, out)
	}
	e.t.Logf("independent verifier: %s", strings.TrimSpace(string(out)))
}

// stops returns the journal's stop records.
func (e *e2e) stops() (out []record.Stop) {
	for _, l := range strings.Split(strings.TrimSpace(e.cmd("", "export", "--config", e.config)), "\n") {
		var s record.Stop
		if record.DecodeAs([]byte(l), &s) == nil {
			out = append(out, s)
		}
	}
	return out
}

func eventually(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("not within %v: %s", limit, what)
}

func TestA3PatchOnAnotherInstanceStopsTheCall(t *testing.T) {
	ci := newStepCI(t, time.Second)
	e := startOn(t, newIDP(t), ci.srv)
	other := e.launch()
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	c := e.long(e.token("deploy-bot", "ci", time.Hour))
	_, at := other.acceptHere(patchJSON("narrow", denyBuild))
	rec := e.mustStop(ci, c, at, 3*time.Second)
	if rec["cause"] != "patch" || rec["reason"] != "denied_by_rule" {
		t.Fatalf("%v", rec)
	}
	e.checkJournal()
}

// TestA8StoppedAlthoughTheJournalRefusesTheRecord: PostgreSQL takes no
// stop record when the right is withdrawn, and takes them again later.
func TestA8StoppedAlthoughTheJournalRefusesTheRecord(t *testing.T) {
	ci := newStepCI(t, 200*time.Millisecond)
	e := startOn(t, newIDP(t), ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	e.sql(`CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no space left'; END $$;
		CREATE TRIGGER refuse_stop BEFORE INSERT ON doorward_journal FOR EACH ROW WHEN (NEW.kind = 'stop') EXECUTE FUNCTION refuse()`)
	c := e.long(e.token("deploy-bot", "ci", time.Hour))
	_, at := e.acceptHere(patchJSON("narrow", denyBuild))
	end := <-ci.ended
	if end.finished || end.at.Sub(at) > time.Second {
		t.Fatalf("not stopped within a second while the journal refused the record: %+v", end)
	}
	if text := c.wait(t); !strings.Contains(text, "stopped (insufficient_authorization), record pending, attempt ") {
		t.Fatalf("%q", text)
	}
	if h := e.health(); !strings.HasPrefix(h, "journal unavailable") {
		t.Fatalf("healthz says %q while a record waits", h)
	}
	before, _, _ := strings.Cut(e.cmd("", "export", "--config", e.config), `"class":"narrow"`)
	if r := e.cmd("", "withdrawal", "--config", e.config, fmt.Sprint(strings.Count(before, "\n")+1)); !strings.Contains(r, "No stop and no end recorded") || strings.Contains(r, "not stopped") {
		t.Errorf("the report while the record waits:\n%s", r)
	}
	e.sql(`DROP TRIGGER refuse_stop ON doorward_journal`)
	eventually(t, 5*time.Second, "the record is written", func() bool { return len(e.stops()) == 1 })
	eventually(t, 5*time.Second, "healthz is well again", func() bool { return strings.HasPrefix(e.health(), "ok") })
	if s := e.stops()[0]; s.Action != record.Stopped || s.MS > 1000 {
		t.Fatalf("%+v", s)
	}
	e.checkJournal()
}

// TestA14AThousandCallsStopTogether holds 1,000 calls open through the
// gateway and withdraws the right behind all of them, while another agent
// goes on calling.
func TestA14AThousandCallsStopTogether(t *testing.T) {
	const calls = 1000
	var open atomic.Int64
	left := make(chan time.Time, calls)
	plain := fakeCI(t)
	ci := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "triggerBuild") || !strings.Contains(string(body), "tools/call") {
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			plain.Config.Handler.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
		w.(http.Flusher).Flush()
		open.Add(1)
		<-r.Context().Done()
		left <- time.Now()
	}))
	t.Cleanup(ci.Close)
	e := startOn(t, newIDP(t), ci)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`,{"agent":"support-bot","server":"ci","ops":["getJobs"],"effect":"allow"}]`))
	token := e.token("deploy-bot", "ci", time.Hour)
	answers := make(chan string, calls)
	for i := range calls {
		// In batches: every decision is journaled first, one after another.
		if i%50 == 0 {
			eventually(t, 20*time.Second, "the calls before run", func() bool { return open.Load() == int64(i) })
		}
		go func() {
			req, _ := http.NewRequest("POST", e.front+"/mcp/ci", strings.NewReader(
				`{"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("MCP-Protocol-Version", "2026-07-28")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				answers <- err.Error()
				return
			}
			defer func() { _ = resp.Body.Close() }()
			last := ""
			for sc := bufio.NewScanner(resp.Body); sc.Scan(); {
				if strings.HasPrefix(sc.Text(), "data:") {
					last = sc.Text()
				}
			}
			answers <- last
		}()
	}
	eventually(t, 60*time.Second, "1,000 calls run", func() bool { return open.Load() == calls })
	_, at := e.acceptHere(patchJSON("narrow", denyBuild))
	refused := 0
	for range 20 {
		if status, body := e.call("support-bot", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"getJobs","arguments":{}}}`); status != 200 || !strings.Contains(body, "done") {
			refused++
			t.Logf("%d %s", status, body)
		}
	}
	if refused > 0 {
		t.Errorf("%d of 20 calls of another agent were refused meanwhile", refused)
	}
	var last time.Time
	for range calls {
		select {
		case x := <-left:
			if x.After(last) {
				last = x
			}
		case <-time.After(20 * time.Second):
			t.Fatal("not every call was stopped")
		}
	}
	t.Logf("the last of 1,000 calls was stopped %v after the patch was accepted", last.Sub(at).Round(time.Millisecond))
	if last.Sub(at) > time.Second {
		t.Errorf("more than a second")
	}
	named := 0
	for range calls {
		if a := <-answers; strings.Contains(a, "stopped (insufficient_authorization), record") {
			named++
		}
	}
	if named != calls {
		t.Errorf("%d of 1,000 agents were told", named)
	}
	eventually(t, 20*time.Second, "1,000 stop records", func() bool { return len(e.stops()) == calls })
	slowest := int64(0)
	for _, s := range e.stops() {
		slowest = max(slowest, s.MS)
	}
	t.Logf("slowest stop by its record: %d ms after the patch record", slowest)
	if slowest > 1000 {
		t.Errorf("more than a second")
	}
	e.checkJournal()
}

// TestA12DenyOfEverythingEndsOpenStreams: a signed patch that denies an
// agent everything on a server also ends what the agent listens to there.
func TestA12DenyOfEverythingEndsOpenStreams(t *testing.T) {
	left := make(chan time.Time, 2)
	plain := fakeCI(t)
	ci := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != "GET" && !strings.Contains(string(body), "subscriptions/listen") {
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			plain.Config.Handler.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/resources/updated\"}\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		left <- time.Now()
	}))
	t.Cleanup(ci.Close)
	e := startOn(t, newIDP(t), ci)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	token := e.token("deploy-bot", "ci", time.Hour)
	ask := func(method, body string) *http.Response {
		req, _ := http.NewRequest(method, e.front+"/mcp/ci", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("MCP-Protocol-Version", "2026-07-28")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	const listen = `{"jsonrpc":"2.0","id":4,"method":"subscriptions/listen","params":{}}`
	get, sub := ask("GET", ""), ask("POST", listen)
	e.acceptHere(unrelated())
	select {
	case <-left:
		t.Fatal("a patch about another agent ended a stream (W-2)")
	case <-time.After(300 * time.Millisecond):
	}
	_, at := e.acceptHere(patchJSON("narrow", `"rules":[{"agent":"deploy-bot","server":"ci","ops":["*"],"effect":"deny"}]`))
	for range 2 {
		select {
		case x := <-left:
			if x.Sub(at) > time.Second {
				t.Errorf("a stream ended %v after the patch", x.Sub(at))
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a stream stayed open")
		}
	}
	if b, err := io.ReadAll(get.Body); err != nil || strings.Contains(string(b), "cancelled") {
		t.Errorf("GET stream: %v %s", err, b)
	}
	if b, err := io.ReadAll(sub.Body); err != nil || !strings.Contains(string(b), `"method":"notifications/cancelled"`) || !strings.Contains(string(b), `"requestId":4`) {
		t.Errorf("listen: %v %s", err, b)
	}
	if resp := ask("GET", ""); resp.StatusCode != 403 {
		t.Errorf("a new GET stream: %d", resp.StatusCode)
	}
	if b, _ := io.ReadAll(ask("POST", listen).Body); !strings.Contains(string(b), "denied_by_rule") {
		t.Errorf("a new listen: %s", b)
	}
	if _, b := e.call("deploy-bot", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); !strings.Contains(b, "getJobs") {
		t.Errorf("tools/list is no stream and stays allowed: %s", b)
	}
	e.checkJournal()
}
