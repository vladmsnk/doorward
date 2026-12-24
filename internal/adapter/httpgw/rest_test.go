package httpgw

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// poller is a tool server of MCP 2025-11-25 that ends the connection of a
// build after one event and gives the rest to whoever asks for it, as that
// version suggests for long calls.
type poller struct {
	*stopRig
	t *testing.T
	// attached gets the event id a request for the rest named; finish lets
	// the build end.
	attached chan string
	finish   chan struct{}
}

const (
	primed   = "id: b-1\nretry: 10\ndata: \n\n"
	listened = "id: g-1\n" + step
	listen   = "id: g-2\n" + step
)

func pollerSetup(t *testing.T) *poller {
	p := &poller{t: t, attached: make(chan string, 64), finish: make(chan struct{})}
	p.stopRig = stopSetup(t, nil)
	p.serve = func(w http.ResponseWriter, r *http.Request, body string) {
		w.Header().Set("Content-Type", "text/event-stream")
		last := r.Header.Get("Last-Event-Id")
		switch {
		case strings.Contains(body, `"build"`):
			_, _ = io.WriteString(w, primed)
		case strings.Contains(body, "prompts/get"):
			_, _ = io.WriteString(w, "id: p-1\n"+step)
		case r.Method != http.MethodGet:
			w.WriteHeader(http.StatusTeapot)
		case strings.HasPrefix(last, "p-"):
			_, _ = io.WriteString(w, "id: p-2\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":12345678901234567890,\"result\":{}}\n\n")
		case last == "":
			_, _ = io.WriteString(w, listened)
		case strings.HasPrefix(last, "g-"):
			_, _ = io.WriteString(w, listen)
		default: // it finds the build by the start of the id
			_, _ = io.WriteString(w, "id: b-2\n"+step)
			_ = http.NewResponseController(w).Flush()
			p.attached <- last
			select {
			case <-p.finish:
				_, _ = io.WriteString(w, "id: b-3\n"+final)
			case <-r.Context().Done():
			}
		}
	}
	return p
}

// ask sends a request in a session and returns the answer.
func (p *poller) ask(method, body, session, last string) (int, string) {
	req, _ := http.NewRequest(method, p.front.URL+"/mcp/ci", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer t")
	req.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	if last != "" {
		req.Header.Set("Last-Event-Id", last)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		p.t.Error(err)
		return 0, ""
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (p *poller) build() {
	p.t.Helper()
	if code, body := p.ask("POST", buildCall, "s-1", ""); code != 200 || body != primed {
		p.t.Fatalf("%d %q", code, body)
	}
	// The agent may have read the end before doorward's handler returns.
	for end := time.Now().Add(time.Second); ; time.Sleep(time.Millisecond) {
		r := p.gw.Running()
		if len(r) == 1 && r[0].Waiting {
			return
		}
		if len(r) != 1 || time.Now().After(end) {
			p.t.Fatalf("after the first poll: %+v", r)
		}
	}
}

func (p *poller) stopsOf() (out []record.Stop) {
	for _, l := range p.store.Lines() {
		var s record.Stop
		if record.DecodeAs(l, &s) == nil {
			out = append(out, s)
		}
	}
	return out
}

func (p *poller) cancelled() {
	p.t.Helper()
	select {
	case c := <-p.cancels:
		if !strings.Contains(c.body, `"requestId":"a-1"`) || c.header.Get("Mcp-Session-Id") != "s-1" || c.header.Get("Last-Event-Id") != "" {
			p.t.Errorf("cancel %s %v", c.body, c.header)
		}
	case <-time.After(5 * time.Second):
		p.t.Error("the tool server was not told")
	}
}

// TestACallGoesOnBetweenItsConnections (W-1): the agent fetches the answer
// in parts. The withdrawal ends the call whichever way it asks.
func TestACallGoesOnBetweenItsConnections(t *testing.T) {
	for name, x := range map[string]struct {
		session, last string
		// counted of the messages the GET brought: none when nobody can say
		// whose they are.
		messages int64
		// told in the stream: in another session the id is another's.
		told bool
	}{
		"the last event":                     {"s-1", "b-1", 1, true},
		"an invented event of the session":   {"s-1", "b-99", 0, true},
		"an invented event, no session":      {"", "b-99", 0, true},
		"the last event, in another session": {"s-2", "b-1", 0, false},
		"the last event, in no session":      {"", "b-1", 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			p := pollerSetup(t)
			p.build()
			rest := make(chan string, 1)
			go func() { _, b := p.ask("GET", "", x.session, x.last); rest <- b }()
			<-p.attached
			time.Sleep(30 * time.Millisecond)
			p.withdraw()
			s := p.stop(t)
			p.cancelled()
			want := "id: b-2\n" + step
			if x.told {
				want += `event: message
data: {"id":"a-1","jsonrpc":"2.0","result":{"content":[{"text":"doorward: stopped (insufficient_authorization), record ` + fmt.Sprint(s.Seq) + `","type":"text"}],"isError":true}}

`
			}
			if got := <-rest; got != want {
				t.Errorf(" got %q\nwant %q", got, want)
			}
			if s.Attempt != "0000000000000001" || s.Connection != record.ConnClosed || s.Cancel != record.CancelSent || s.Answer != record.AnswerPartial || s.Messages != x.messages {
				t.Errorf("%+v", s)
			}
			waitOutcome(t, p.store, s.Attempt, "unknown")
			if code, _ := p.ask("GET", "", x.session, x.last); code != 403 {
				t.Errorf("asked again: %d", code)
			}
			if n := len(p.stopsOf()); n != 1 {
				t.Errorf("%d stop records", n)
			}
		})
	}
}

// TestACallWithoutAConnection: the right ends between two polls, or after
// the agent hung up.
func TestACallWithoutAConnection(t *testing.T) {
	t.Run("between two polls", func(t *testing.T) {
		p := pollerSetup(t)
		p.build()
		p.withdraw()
		p.cancelled()
		if s := p.stop(t); s.Connection != record.ConnNotOpen || s.Cancel != record.CancelSent || s.Answer != record.AnswerPartial {
			t.Errorf("%+v", s)
		}
		before := p.calls.Load()
		if code, _ := p.ask("GET", "", "s-1", "b-1"); code != 403 || p.calls.Load() != before {
			t.Errorf("the rest of a stopped answer: %d", code)
		}
		if n := len(p.gw.Running()); n != 0 {
			t.Errorf("%d requests still run", n)
		}
	})
	for version, want := range map[string]int{"2025-06-18": 1, "2026-07-28": 0} {
		t.Run("the agent hung up, "+version, func(t *testing.T) {
			g := stopSetup(t, nil)
			ctx, hangUp := context.WithCancel(context.Background())
			req, _ := http.NewRequestWithContext(ctx, "POST", g.front.URL+"/mcp/ci", strings.NewReader(buildCall))
			req.Header.Set("Authorization", "Bearer t")
			req.Header.Set("Mcp-Protocol-Version", version)
			go func() { <-g.reached; hangUp() }()
			if resp, err := http.DefaultClient.Do(req); err == nil {
				_ = resp.Body.Close()
				t.Fatal("answered")
			}
			<-g.left
			waitOutcome(t, g.store, "0000000000000001", "unknown")
			if n := len(g.gw.Running()); n != want {
				t.Fatalf("%d requests run", n)
			}
			g.withdraw()
			if want == 0 {
				return
			}
			if s := g.stop(t); s.Connection != record.ConnNotOpen || s.Cancel != record.CancelSent || s.Answer != record.AnswerNone {
				t.Errorf("%+v", s)
			}
		})
	}
	t.Run("the tool server broke off", func(t *testing.T) {
		g := stopSetup(t, nil)
		g.serve = func(http.ResponseWriter, *http.Request, string) { panic(http.ErrAbortHandler) }
		_, _ = io.ReadAll(post(t, g.front.URL+"/mcp/ci", buildCall, map[string]string{"Authorization": "Bearer t"}).Body)
		g.withdraw()
		if s := g.stop(t); s.Connection != record.ConnNotOpen || s.Cancel != record.CancelSent {
			t.Errorf("%+v", s)
		}
	})
}

// TestTheOthersOfTheSessionGoOn (W-2): a stop ends neither another call
// that is fetched in parts nor the stream the agent listens to.
func TestTheOthersOfTheSessionGoOn(t *testing.T) {
	p := pollerSetup(t)
	if _, b := p.ask("GET", "", "s-1", ""); b != listened {
		t.Fatalf("%q", b)
	}
	if code, _ := p.ask("POST", promptCall, "s-1", ""); code != 200 {
		t.Fatal(code)
	}
	if code, _ := p.ask("POST", buildCall, "s-1", ""); code != 200 {
		t.Fatal(code)
	}
	keep := p.rules.p.Load().Rules[0]
	keep.Rule.Ops = []string{"rpc:prompts/get"}
	p.change(keep)
	p.cancelled()
	p.stop(t)
	for last, want := range map[string]string{"p-1": `"result"`, "g-1": "id: g-2"} {
		if code, b := p.ask("GET", "", "s-1", last); code != 200 || !strings.Contains(b, want) {
			t.Errorf("the rest after %s: %d %q", last, code, b)
		}
	}
	// Both ended by themselves. What was given of them may be asked for again.
	for _, last := range []string{"p-1", "p-2", "g-2"} {
		if code, _ := p.ask("GET", "", "s-1", last); code != 200 {
			t.Errorf("again after %s: %d", last, code)
		}
	}
	if code, _ := p.ask("GET", "", "s-1", "b-1"); code != 403 {
		t.Errorf("the rest of the stopped answer: %d", code)
	}
	if n := len(p.stopsOf()); n != 1 {
		t.Errorf("%d stop records", n)
	}
}

// TestAnAnswerFetchedInPartsEndsTheCall: a later withdrawal finds nothing.
func TestAnAnswerFetchedInPartsEndsTheCall(t *testing.T) {
	p := pollerSetup(t)
	p.build()
	close(p.finish)
	if _, b := p.ask("GET", "", "s-1", "b-1"); !strings.Contains(b, `"result"`) {
		t.Fatalf("%q", b)
	}
	for end := time.Now().Add(time.Second); len(p.gw.Running()) > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still running")
		}
	}
	waitOutcome(t, p.store, "0000000000000002", "ok")
	p.withdraw()
	time.Sleep(50 * time.Millisecond)
	if n := len(p.stopsOf()); n != 0 || len(p.cancels) != 0 {
		t.Errorf("%d stop records, %d cancels", n, len(p.cancels))
	}
}

// TestDenyOfEverythingWhileFetching: the call and the stream that carries
// it both end, and the agent hears of the call.
func TestDenyOfEverythingWhileFetching(t *testing.T) {
	p := pollerSetup(t)
	p.build()
	rest := make(chan string, 1)
	go func() { _, b := p.ask("GET", "", "s-1", "b-1"); rest <- b }()
	<-p.attached
	p.change(policy.Active{ID: "d/0", Rule: policy.Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{policy.Any}, Effect: policy.Deny}})
	p.cancelled()
	if got := <-rest; !strings.Contains(got, `"id":"a-1"`) || !strings.Contains(got, "stopped") {
		t.Errorf("%q", got)
	}
	for end := time.Now().Add(5 * time.Second); len(p.stopsOf()) < 2; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%+v", p.stopsOf())
		}
	}
}

// TestStopsAmongPolls races withdrawals with calls that are fetched in
// parts. No result may reach an agent whose call was stopped.
func TestStopsAmongPolls(t *testing.T) {
	for range 30 {
		p := pollerSetup(t)
		var wg sync.WaitGroup
		results := make(chan string, 64)
		for i := range 16 {
			wg.Go(func() {
				session := fmt.Sprint("s-", i)
				if code, _ := p.ask("POST", buildCall, session, ""); code != 200 {
					return
				}
				for range 3 {
					_, b := p.ask("GET", "", session, "b-1")
					results <- b
				}
			})
		}
		for range 5 {
			<-p.attached
		}
		p.withdraw()
		close(p.finish)
		wg.Wait()
		close(results)
		stopped := map[string]bool{}
		for _, s := range p.stopsOf() {
			if stopped[s.Attempt] {
				t.Fatalf("stopped twice: %+v", s)
			}
			stopped[s.Attempt] = true
		}
		for b := range results {
			if strings.Contains(b, `"result"`) && !strings.Contains(b, "stopped") {
				t.Fatalf("a result after the withdrawal: %q", b)
			}
		}
		for len(p.cancels) > 0 {
			<-p.cancels
		}
		if n := len(p.gw.Running()); n != 0 {
			t.Fatalf("%d requests still run", n)
		}
	}
}

// TestAnAnswerIsWholeOrStopped races withdrawals with answers that end:
// what the agent has is what the records say.
func TestAnAnswerIsWholeOrStopped(t *testing.T) {
	jitter := func(ms int) { time.Sleep(time.Duration(rand.IntN(ms * int(time.Millisecond)))) }
	for name, answer := range map[string][]string{
		"text/event-stream": {step, final},
		"application/json":  {`{"jsonrpc":"2.0","id":"a-1",`, `"result":{"content":[]}}`},
	} {
		for round := range 12 {
			g := stopSetup(t, nil)
			g.cancels = make(chan sent, 256)
			g.serve = func(w http.ResponseWriter, _ *http.Request, _ string) {
				jitter(6)
				w.Header().Set("Content-Type", name)
				for _, part := range answer {
					_, _ = io.WriteString(w, part)
					_ = http.NewResponseController(w).Flush()
					jitter(1)
				}
			}
			var wg sync.WaitGroup
			var whole, stopped, denied atomic.Int64
			for range 100 {
				wg.Go(func() {
					jitter(6)
					req, _ := http.NewRequest("POST", g.front.URL+"/mcp/ci", strings.NewReader(buildCall))
					req.Header.Set("Authorization", "Bearer t")
					resp, err := http.DefaultClient.Do(req)
					if err != nil {
						stopped.Add(1)
						return
					}
					b, err := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					switch {
					case strings.Contains(string(b), "doorward: denied"):
						denied.Add(1)
					case err != nil || strings.Contains(string(b), "doorward: stopped"):
						stopped.Add(1)
					default:
						whole.Add(1)
					}
				})
			}
			time.Sleep(time.Duration(4+round) * time.Millisecond)
			g.withdraw()
			wg.Wait()
			var ok, stops int64
			for end := time.Now().Add(5 * time.Second); ok+stops+denied.Load() < 100 && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
				ok, stops = 0, 0
				for _, l := range g.store.Lines() {
					var s record.Stop
					var o record.Outcome
					switch {
					case record.DecodeAs(l, &s) == nil && s.Answer != record.AnswerComplete:
						stops++
					case s.Answer == record.AnswerComplete, record.DecodeAs(l, &o) == nil && o.Status == "ok":
						ok++
					}
				}
			}
			if ok != whole.Load() || stops != stopped.Load() {
				t.Errorf("%s: the agents have %d whole answers and %d stopped, the journal %d and %d", name, whole.Load(), stopped.Load(), ok, stops)
			}
		}
	}
}

// worker is a tool server that keeps its running requests by id, as the
// MCP SDKs do, and that no closed connection stops.
type worker struct {
	mu    sync.Mutex
	abort map[string]context.CancelFunc
	began chan struct{}
	// ended gets whether the work was finished.
	ended chan bool
}

func newWorker() *worker {
	return &worker{abort: map[string]context.CancelFunc{}, began: make(chan struct{}, 1), ended: make(chan bool, 1)}
}

func (s *worker) handle(w http.ResponseWriter, _ *http.Request, body string) {
	var m struct {
		ID     json.RawMessage
		Method string
	}
	_ = json.Unmarshal([]byte(body), &m)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.mu.Lock()
	s.abort[string(m.ID)] = cancel
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.abort, string(m.ID)); s.mu.Unlock() }()
	if m.Method == "tools/call" {
		s.began <- struct{}{}
		select {
		case <-ctx.Done():
			s.ended <- false
		case <-time.After(3 * time.Second):
			s.ended <- true
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":"a-1","result":{}}`)
}

// stopIn cancels the way the SDKs do, from the message the rig received.
func (s *worker) stopIn(t *testing.T, g *stopRig) {
	t.Helper()
	var m struct {
		Params struct{ RequestID json.RawMessage }
	}
	select {
	case c := <-g.cancels:
		_ = json.Unmarshal([]byte(c.body), &m)
	case <-time.After(2 * time.Second):
		t.Error("no cancel")
	}
	s.mu.Lock()
	if f := s.abort[string(m.Params.RequestID)]; f != nil {
		f()
	}
	s.mu.Unlock()
	if <-s.ended {
		t.Error("the work ran to its end after the withdrawal")
	}
}

// TestTheCancelFindsTheCall (W-1), although another request came with its
// id, or a proxy gave up waiting for it.
func TestTheCancelFindsTheCall(t *testing.T) {
	h := map[string]string{"Authorization": "Bearer t", "Mcp-Protocol-Version": "2025-11-25", "Mcp-Session-Id": "s-1"}
	t.Run("another request with its id", func(t *testing.T) {
		g, s := stopSetup(t, nil), newWorker()
		g.serve = s.handle
		done := make(chan string, 1)
		go func() {
			b, _ := io.ReadAll(post(t, g.front.URL+"/mcp/ci", buildCall, h).Body)
			done <- string(b)
		}()
		<-s.began
		b, _ := io.ReadAll(post(t, g.front.URL+"/mcp/ci", `{"jsonrpc":"2.0","id":"a-1","method":"ping"}`, h).Body)
		if !strings.Contains(string(b), record.ReasonIDInUse) {
			t.Errorf("%s", b)
		}
		g.withdraw()
		s.stopIn(t, g)
		if got := <-done; !strings.Contains(got, "stopped") {
			t.Error(got)
		}
	})
	for _, status := range []int{http.StatusGatewayTimeout, timeoutOccurred} {
		t.Run(fmt.Sprint("a proxy answers ", status), func(t *testing.T) {
			g, s := stopSetup(t, nil), newWorker()
			g.serve = func(w http.ResponseWriter, r *http.Request, body string) {
				go s.handle(httptest.NewRecorder(), r, body)
				<-s.began
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "timeout")
			}
			resp := post(t, g.front.URL+"/mcp/ci", buildCall, h)
			if b, _ := io.ReadAll(resp.Body); resp.StatusCode != status || string(b) != "timeout" {
				t.Errorf("%d %s", resp.StatusCode, b)
			}
			waitOutcome(t, g.store, "0000000000000001", "unknown")
			g.withdraw()
			s.stopIn(t, g)
			if r := g.stop(t); r.Connection != record.ConnNotOpen || r.Cancel != record.CancelSent {
				t.Errorf("%+v", r)
			}
		})
	}
	t.Run("any other error is an answer", func(t *testing.T) {
		g := stopSetup(t, nil)
		g.serve = func(w http.ResponseWriter, _ *http.Request, _ string) { w.WriteHeader(http.StatusBadGateway) }
		_, _ = io.ReadAll(post(t, g.front.URL+"/mcp/ci", buildCall, h).Body)
		waitOutcome(t, g.store, "0000000000000001", "error")
		if n := len(g.gw.Running()); n != 0 {
			t.Errorf("%d requests run", n)
		}
	})
}

// TestTheCancelFollowsTheCall to where its server sent it, on the same
// host only.
func TestTheCancelFollowsTheCall(t *testing.T) {
	for name, elsewhere := range map[string]bool{"the same server": false, "another server": true} {
		t.Run(name, func(t *testing.T) {
			g := stopSetup(t, nil)
			cancelled := make(chan string, 4)
			mux := http.NewServeMux()
			work := func(w http.ResponseWriter, r *http.Request) {
				if b, _ := io.ReadAll(r.Body); strings.Contains(string(b), "notifications/cancelled") {
					cancelled <- r.URL.Path
					w.WriteHeader(http.StatusAccepted)
					return
				}
				g.reached <- struct{}{}
				<-r.Context().Done()
			}
			other := httptest.NewServer(http.HandlerFunc(work))
			t.Cleanup(other.Close)
			to := "/mcp/"
			if elsewhere {
				to = other.URL
			}
			mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, http.StatusTemporaryRedirect) })
			mux.HandleFunc("/mcp/", work)
			g.behind(t, mux)
			go func() { <-g.reached; g.withdraw() }()
			_, _ = io.ReadAll(post(t, g.front.URL+"/mcp/ci", buildCall, map[string]string{"Authorization": "Bearer t"}).Body)
			want := map[bool]string{false: record.CancelSent, true: record.CancelFailed}[elsewhere]
			if s := g.stop(t); s.Cancel != want || len(cancelled) != map[bool]int{false: 1, true: 0}[elsewhere] {
				t.Errorf("cancel %s, %d arrived", s.Cancel, len(cancelled))
			}
		})
	}
}

// behind puts another tool server behind the rig's gateway.
func (g *stopRig) behind(t *testing.T, h http.Handler) {
	t.Helper()
	up := httptest.NewServer(h)
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL + "/mcp")
	g.front = httptest.NewServer(New(g.gw, Config{PublicURL: "https://gw.example", Client: http.DefaultClient, Now: time.Now, Issuer: "https://idp.example",
		Servers: map[string]Server{"ci": {Upstream: u, Credential: "Bearer upstream-secret"}}}))
	t.Cleanup(g.front.Close)
}

// TestAnUnknownStreamIsNotTheAnswer (W-5): it may bring anything. It ends
// with the call, and neither counts for it nor finishes it.
func TestAnUnknownStreamIsNotTheAnswer(t *testing.T) {
	g := stopSetup(t, nil)
	streamed := make(chan struct{}, 1)
	g.serve = func(w http.ResponseWriter, r *http.Request, _ string) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "id: g-8\n"+step+"id: g-9\n"+final)
			_ = http.NewResponseController(w).Flush()
			streamed <- struct{}{}
		} else {
			g.reached <- struct{}{}
		}
		<-r.Context().Done()
	}
	h := map[string]string{"Authorization": "Bearer t", "Mcp-Session-Id": "s-1"}
	call := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(post(t, g.front.URL+"/mcp/ci", buildCall, h).Body)
		call <- string(b)
	}()
	<-g.reached
	stream := make(chan string, 1)
	go func() {
		req, _ := http.NewRequest("GET", g.front.URL+"/mcp/ci", nil)
		req.Header.Set("Authorization", "Bearer t")
		req.Header.Set("Mcp-Session-Id", "s-1")
		req.Header.Set("Last-Event-Id", "g-7") // from before a restart
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		stream <- string(b)
	}()
	<-streamed
	time.Sleep(50 * time.Millisecond)
	g.withdraw()
	s := g.stop(t)
	if s.Answer != record.AnswerNone || s.Messages != 0 {
		t.Errorf("answer %s, %d messages", s.Answer, s.Messages)
	}
	if got := <-call; !strings.Contains(got, fmt.Sprint("record ", s.Seq)) {
		t.Errorf("the call got %q", got)
	}
	if got := <-stream; strings.Contains(got, "stopped") {
		t.Errorf("told twice: %q", got)
	}
}

// TestALongMessageIsNotAlwaysTheAnswer (W-1): too long to read, it is
// taken for it only when the stream ends with it by itself.
func TestALongMessageIsNotAlwaysTheAnswer(t *testing.T) {
	long := `data: {"jsonrpc":"2.0","method":"notifications/message","params":{"data":"` + strings.Repeat("x", maxInspect) + "\"}}\n\n"
	for name, x := range map[string]struct {
		stream string
		hangUp bool
		goesOn bool
	}{
		"the agent leaves after it": {"id: 1\n" + long, true, true},
		"another follows it":        {"id: 1\n" + long + "id: 2\n" + step, false, true},
		"the stream ends with it":   {"id: 1\n" + long, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			g := stopSetup(t, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			g.serve = func(w http.ResponseWriter, r *http.Request, _ string) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, x.stream)
				if x.hangUp {
					_ = http.NewResponseController(w).Flush()
					<-r.Context().Done()
				}
			}
			req, _ := http.NewRequestWithContext(ctx, "POST", g.front.URL+"/mcp/ci", strings.NewReader(buildCall))
			req.Header.Set("Authorization", "Bearer t")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.CopyN(io.Discard, resp.Body, int64(len(x.stream)))
			cancel()
			_ = resp.Body.Close()
			var ended bool
			for end := time.Now().Add(5 * time.Second); !ended && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
				r := g.gw.Running()
				ended = len(r) == 0 || r[0].Waiting
			}
			if n := len(g.gw.Running()); (n == 1) != x.goesOn {
				t.Errorf("%d requests run", n)
			}
		})
	}
}

// TestWhatAWaitingCallKeeps is all counted, or an agent could fill the
// memory with what it chose to send.
func TestWhatAWaitingCallKeeps(t *testing.T) {
	m := read(`{"jsonrpc":"2.0","id":"` + strings.Repeat("i", 1000) + `","method":"tools/call","params":{"name":"build"}}`)
	h := http.Header{"X-Pad": {strings.Repeat("h", 5000)}}
	if n := sizeOf(m, h); n < 9000 || n > 16000 {
		t.Errorf("%d bytes", n)
	}
}
