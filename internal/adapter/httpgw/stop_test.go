package httpgw

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type anyToken struct{}

func (anyToken) Verify(context.Context, string, string) (identity.Claims, error) {
	return identity.Claims{Sub: "anna", ClientID: "deploy-bot"}, nil
}

type changing struct {
	p atomic.Pointer[policy.State]
	// after runs once the rule set was read.
	after func()
}

func (r *changing) Err() error { return nil }
func (r *changing) Current() *policy.State {
	s := r.p.Load()
	if r.after != nil {
		r.after()
	}
	return s
}

type stopRig struct {
	front *httptest.Server
	up    *url.URL
	store *memstore.Store
	rules *changing
	gw    *gateway.Gateway
	// reached gets a value when the tool server has done what the test
	// waits for; left when its connection was closed.
	reached, left chan struct{}
	calls         atomic.Int64
	// cancels gets each cancel message, answered with cancelStatus, or
	// not at all when that is 0.
	cancels      chan sent
	cancelStatus int
	// serve, if set, is the tool server but for the cancels.
	serve func(w http.ResponseWriter, r *http.Request, body string)
}

type sent struct {
	body   string
	header http.Header
}

func read(body string) message.Message {
	return message.Read("POST", []byte(body), false, message.Headers{})
}

// stopSetup runs the gateway in enforce mode before a tool server that
// sends answer and then works until its connection closes.
func stopSetup(t *testing.T, answer func(w http.ResponseWriter, r *http.Request)) *stopRig {
	t.Helper()
	g := &stopRig{store: &memstore.Store{}, rules: &changing{}, reached: make(chan struct{}, 8), left: make(chan struct{}, 8), cancels: make(chan sent, 64), cancelStatus: 202}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "notifications/cancelled") {
			g.cancels <- sent{string(body), r.Header.Clone()}
			if g.cancelStatus == 0 {
				<-r.Context().Done()
				return
			}
			w.WriteHeader(g.cancelStatus)
			return
		}
		g.calls.Add(1)
		if g.serve != nil {
			g.serve(w, r, string(body))
			return
		}
		if answer != nil {
			answer(w, r)
			_ = http.NewResponseController(w).Flush()
		}
		g.reached <- struct{}{}
		<-r.Context().Done()
		g.left <- struct{}{}
	}))
	t.Cleanup(up.Close)
	j := journal.New(g.store, time.Now)
	cat, _ := catalog.Load(context.Background(), j)
	tools, _ := domcat.ToolsFromAnswer([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"build","inputSchema":{}}]}}`))
	_ = cat.Saw(context.Background(), "ci", tools)
	s := policy.Genesis()
	s.Modes["ci"] = policy.Enforce
	s.Confirmations["ci\x00build"] = domcat.Confirmation{Server: "ci", Op: "build", Digest: tools[0].Digest, Tier: domcat.Write}
	s.Rules = []policy.Active{{ID: "g/0", Rule: policy.Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{"build", "rpc:prompts/get"}, Effect: policy.Allow}}}
	g.rules.p.Store(s)
	g.up, _ = url.Parse(up.URL + "/mcp")
	g.listen(t, anyToken{})
	return g
}

// listen puts doorward in front of the tool server, with the tokens that
// a verifier accepts.
func (g *stopRig) listen(t *testing.T, tokens gateway.Verifier) {
	j := journal.New(g.store, time.Now)
	cat, _ := catalog.Load(context.Background(), j)
	var n atomic.Int64
	g.gw = gateway.New(j, cat, g.rules, tokens, time.Now, func() string { return fmt.Sprintf("%016x", n.Add(1)) })
	g.front = httptest.NewServer(New(g.gw, Config{PublicURL: "https://gw.example", Client: http.DefaultClient, Now: time.Now, Issuer: "https://idp.example",
		Servers: map[string]Server{"ci": {Upstream: g.up, Credential: "Bearer upstream-secret"}}}))
	t.Cleanup(g.front.Close)
}

// withdraw takes every grant away.
func (g *stopRig) withdraw() { g.change() }

// change replaces the rules in force.
func (g *stopRig) change(rules ...policy.Active) {
	next := *g.rules.p.Load()
	next.Rules, next.Version = rules, record.HashOf([]byte("withdrawn"))
	g.rules.p.Store(&next)
	g.gw.RulesChanged([]policy.Change{{State: &next, Patch: record.HashOf([]byte("patch")), At: time.Now()}})
}

func (g *stopRig) stop(t *testing.T) record.Stop {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		for _, l := range g.store.Lines() {
			var s record.Stop
			if record.DecodeAs(l, &s) == nil {
				return s
			}
		}
	}
	t.Fatal("no stop record")
	return record.Stop{}
}

const (
	buildCall  = `{"jsonrpc":"2.0","id":"a-1","method":"tools/call","params":{"name":"build","arguments":{}}}`
	promptCall = `{"jsonrpc":"2.0","id":12345678901234567890,"method":"prompts/get","params":{"name":"p"}}`
	step       = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n"
	asks       = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"a-1\",\"method\":\"sampling/createMessage\",\"params\":{}}\n\n"
	final      = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"a-1\",\"result\":{\"content\":[]}}\n\n"
)

func sends(contentType, encoding, body string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		if encoding != "" {
			w.Header().Set("Content-Encoding", encoding)
		}
		_, _ = io.WriteString(w, body)
	}
}

func TestStoppedAnswers(t *testing.T) {
	const why = "doorward: stopped (insufficient_authorization), record %d"
	toolStop := `{"id":"a-1","jsonrpc":"2.0","result":{"content":[{"text":"` + why + `","type":"text"}],"isError":true}}`
	cases := []struct {
		name     string
		request  string
		answer   func(http.ResponseWriter, *http.Request)
		body     string
		broken   bool
		part     string
		messages int64
	}{
		{"a tool call before its answer", buildCall, nil, toolStop, false, record.AnswerNone, 0},
		{"another request before its answer", promptCall, nil, `{"error":{"code":-32001,"message":"` + why + `"},"id":12345678901234567890,"jsonrpc":"2.0"}`, false, record.AnswerNone, 0},
		{"between two events", buildCall, sends("text/event-stream", "", step+step), step + step + "event: message\ndata: " + toolStop + "\n\n", false, record.AnswerPartial, 2},
		{"in the middle of an event", buildCall, sends("text/event-stream", "", step+"data: {\"json"), step + "data: {\"json\nevent: cut\n\nevent: message\ndata: " + toolStop + "\n\n", false, record.AnswerPartial, 1},
		{"after a request of the server's own with the same id", buildCall, sends("text/event-stream", "", asks), asks + "event: message\ndata: " + toolStop + "\n\n", false, record.AnswerPartial, 1},
		{"after the answer, before the stream ends", buildCall, sends("text/event-stream", "", step+final), step + final, false, record.AnswerComplete, 2},
		{"in a JSON answer", buildCall, sends("application/json", "", `{"jsonrpc":"2.0","id":"a-1","res`), `{"jsonrpc":"2.0","id":"a-1","res`, true, record.AnswerPartial, 0},
		{"in a compressed event stream", buildCall, sends("text/event-stream", "gzip", "\x1f\x8bnot readable"), "\x1f\x8bnot readable", true, record.AnswerPartial, 0},
	}
	for _, x := range cases {
		t.Run(x.name, func(t *testing.T) {
			g := stopSetup(t, x.answer)
			req, _ := http.NewRequest("POST", g.front.URL+"/mcp/ci", strings.NewReader(x.request))
			req.Header.Set("Authorization", "Bearer t")
			req.Header.Set("Accept-Encoding", "identity")
			go func() {
				<-g.reached
				// Until the gateway has passed on what was sent.
				time.Sleep(30 * time.Millisecond)
				g.withdraw()
			}()
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			<-g.left
			s := g.stop(t)
			want := x.body
			if strings.Contains(want, "%d") {
				want = fmt.Sprintf(want, s.Seq)
			}
			if resp.StatusCode != 200 || string(got) != want {
				t.Errorf("%d\n got %q\nwant %q", resp.StatusCode, got, want)
			}
			if x.broken != errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("a cut answer must break the connection, any other must not: %v", err)
			}
			if s.Answer != x.part || s.Messages != x.messages || s.Connection != record.ConnClosed || s.Reason != policy.ReasonNotAllowed {
				t.Errorf("%+v", s)
			}
			waitOutcome(t, g.store, s.Attempt, "unknown")
		})
	}
}

// TestA12DenyOfEverythingEndsStreams: the two kinds of open stream end,
// each in its own way, and new ones are refused.
func TestA12DenyOfEverythingEndsStreams(t *testing.T) {
	const listen = `{"jsonrpc":"2.0","id":"l-1","method":"subscriptions/listen","params":{}}`
	everything := policy.Active{ID: "d/0", Rule: policy.Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{policy.Any}, Effect: policy.Deny}}
	cases := []struct {
		name, method, request, last string
		status                      int
		refusal                     string
	}{
		{"GET stream", "GET", "", "", 403, ""},
		{"subscriptions/listen", "POST", listen,
			"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"reason\":\"doorward: stopped (insufficient_authorization), record %d\",\"requestId\":\"l-1\"}}\n\n",
			200, "denied (denied_by_rule)"},
	}
	for _, x := range cases {
		t.Run(x.name, func(t *testing.T) {
			g := stopSetup(t, sends("text/event-stream", "", step))
			ask := func() (*http.Response, string) {
				req, _ := http.NewRequest(x.method, g.front.URL+"/mcp/ci", strings.NewReader(x.request))
				req.Header.Set("Authorization", "Bearer t")
				req.Header.Set("MCP-Protocol-Version", "2026-07-28")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				b, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				return resp, string(b)
			}
			go func() {
				<-g.reached
				time.Sleep(30 * time.Millisecond)
				g.change(everything)
			}()
			_, got := ask()
			<-g.left
			s := g.stop(t)
			want := step + x.last
			if strings.Contains(want, "%d") {
				want = fmt.Sprintf(want, s.Seq)
			}
			if got != want {
				t.Errorf(" got %q\nwant %q", got, want)
			}
			if s.Rule != "d/0" || s.Messages != 1 || s.Cancel != record.CancelNotNeeded {
				t.Errorf("%+v", s)
			}
			if resp, body := ask(); resp.StatusCode != x.status || !strings.Contains(body, x.refusal) || g.calls.Load() != 1 {
				t.Errorf("a new stream: %d %s, the tool server saw %d", resp.StatusCode, body, g.calls.Load())
			}
		})
	}
}

func waitOutcome(t *testing.T, store *memstore.Store, attempt, status string) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		for _, l := range store.Lines() {
			var o record.Outcome
			if record.DecodeAs(l, &o) == nil && o.Attempt == attempt {
				if o.Status != status {
					t.Fatalf("outcome %+v", o)
				}
				return
			}
		}
	}
	t.Fatal("no outcome record")
}

// TestStoppedBeforeForwarding: the patch lands right after the decision
// read the rule set (A4), so the tool server must never hear of the call.
func TestStoppedBeforeForwarding(t *testing.T) {
	g := stopSetup(t, nil)
	g.rules.after = func() { g.rules.after = nil; g.withdraw() }
	resp := post(t, g.front.URL+"/mcp/ci", buildCall, map[string]string{"Authorization": "Bearer t"})
	body, _ := io.ReadAll(resp.Body)
	s := g.stop(t)
	if !strings.Contains(string(body), fmt.Sprintf("stopped (insufficient_authorization), record %d", s.Seq)) {
		t.Errorf("%s", body)
	}
	if g.calls.Load() != 0 || s.Connection != record.ConnNeverOpened || s.Answer != record.AnswerNone || s.Cancel != record.CancelNotNeeded {
		t.Errorf("the tool server was called %d times: %+v", g.calls.Load(), s)
	}
}

// TestAnAgentThatDoesNotReadDelaysNothing (F-17): its connection is full
// when the right is withdrawn.
func TestAnAgentThatDoesNotReadDelaysNothing(t *testing.T) {
	g := stopSetup(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for r.Context().Err() == nil {
			if _, err := io.WriteString(w, strings.Repeat(step, 200)); err != nil {
				return
			}
		}
	})
	conn, err := net.Dial("tcp", strings.TrimPrefix(g.front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	fmt.Fprintf(conn, "POST /mcp/ci HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer t\r\nContent-Length: %d\r\n\r\n%s", len(buildCall), buildCall)
	time.Sleep(500 * time.Millisecond)
	at := time.Now()
	g.withdraw()
	select {
	case <-g.left:
	case <-time.After(5 * time.Second):
		t.Fatal("the tool server's connection stayed open")
	}
	s := g.stop(t)
	if d := time.Since(at); d > time.Second || s.MS > 1000 {
		t.Errorf("stopped and recorded after %v, %d ms by the record", d, s.MS)
	}
	waitOutcome(t, g.store, s.Attempt, "unknown")
	if d := time.Since(at); d > 5*time.Second {
		t.Errorf("the call went on for %v", d)
	}
}

func TestJournalDownNamesTheAttempt(t *testing.T) {
	g := stopSetup(t, nil)
	go func() {
		<-g.reached
		g.store.Break(errors.New("down"))
		g.withdraw()
	}()
	resp := post(t, g.front.URL+"/mcp/ci", buildCall, map[string]string{"Authorization": "Bearer t"})
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "stopped (insufficient_authorization), record pending, attempt 0000000000000001") {
		t.Errorf("%s", body)
	}
	health, _ := http.Get(g.front.URL + "/healthz")
	_ = health.Body.Close()
	if health.StatusCode != 503 {
		t.Errorf("healthz %d while a stop record waits", health.StatusCode)
	}
	g.store.Break(nil)
	if err := g.gw.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := g.stop(t); s.Attempt != "0000000000000001" {
		t.Errorf("%+v", s)
	}
}

// messagesOf is a plain reading of an event stream, as a client does it.
func messagesOf(stream []byte) (out [][]byte) {
	s := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(stream))
	var data []string
	name := ""
	for i, line := range strings.Split(s, "\n") {
		if i == strings.Count(s, "\n") {
			break // no line end: not a line yet
		}
		if line == "" {
			if d := strings.Join(data, "\n"); d != "" && (name == "" || name == "message") {
				out = append(out, []byte(d))
			}
			data, name = nil, ""
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "data":
			data = append(data, value)
		case "event":
			name = value
		}
	}
	return out
}

// FuzzEvents: however a stream is cut into chunks, the same messages are
// counted as a client reads, and after a cut the client reads exactly one
// more: doorward's.
func FuzzEvents(f *testing.F) {
	for _, s := range []string{step + final, "data: a\ndata: b\n\n", "data: a\r\n\r\ndata: b\r\rdata", ": ping\n\n", "event: x\ndata: 1\n\ndata:\n\n", "id: 1\ndata: \n\nda", "data: a\r"} {
		f.Add([]byte(s), 3)
	}
	f.Fuzz(func(t *testing.T, stream []byte, size int) {
		size = max(1, size%64)
		whole, parts := &events{id: []byte(`"a-1"`), given: &gateway.EventIDs{}}, &events{id: []byte(`"a-1"`), given: &gateway.EventIDs{}}
		whole.read(stream)
		for rest := stream; len(rest) > 0; rest = rest[min(size, len(rest)):] {
			parts.read(rest[:min(size, len(rest))])
		}
		if whole.messages != parts.messages || whole.answered != parts.answered || !bytes.Equal(whole.end(), parts.end()) {
			t.Fatalf("chunks of %d change the reading", size)
		}
		whole.cut()
		if parts.cut(); !reflect.DeepEqual(whole.given, parts.given) {
			t.Fatalf("chunks of %d change the event ids", size)
		}
		if n := len(messagesOf(stream)); int64(n) != whole.messages {
			t.Fatalf("counted %d of %d messages", whole.messages, n)
		}
		after := messagesOf(append(append(bytes.Clone(stream), whole.end()...), "event: message\ndata: stopped\n\n"...))
		if int64(len(after)) != whole.messages+1 || string(after[len(after)-1]) != "stopped" {
			t.Fatalf("after the cut a client reads %q", after)
		}
	})
}
