package httpgw

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// people verifies the tokens of two persons who use the same client.
type people struct{}

func (people) Verify(_ context.Context, _, token string) (identity.Claims, error) {
	return identity.Claims{Sub: token, Sid: "sid-" + token, ClientID: "deploy-bot"}, nil
}

func peopleSetup(t *testing.T, serve func(w http.ResponseWriter, r *http.Request, body string)) *stopRig {
	g := stopSetup(t, nil)
	g.serve = serve
	g.listen(t, people{})
	return g
}

func (g *stopRig) endSession(person string) {
	g.gw.StopCovered(func(c identity.Claims) bool { return c.Sub == person }, gateway.Withdrawn{Event: "e-1", At: time.Now()})
}

// as sends a request with a person's token and returns the answer.
func (g *stopRig) as(t *testing.T, person, method, body, session, last string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, g.front.URL+"/mcp/ci", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+person)
	req.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	if last != "" {
		req.Header.Set("Last-Event-Id", last)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error(err)
		return 0, ""
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// wait has n requests go on without a connection.
func (g *stopRig) wait(t *testing.T, n int) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		waiting := 0
		for _, x := range g.gw.Running() {
			if x.Waiting {
				waiting++
			}
		}
		if waiting == n {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%+v", g.gw.Running())
		}
	}
}

const quickPrompt = `{"jsonrpc":"2.0","id":"a-1","method":"prompts/get","params":{"name":"p"}}`

// numbered is a tool server that counts the events of each session, as
// MCP allows, and closes the connection of a long call.
type numbered struct {
	mu   sync.Mutex
	sent map[string][]string
	done chan struct{}
}

func (s *numbered) add(session, data string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent[session] = append(s.sent[session], data)
	return fmt.Sprintf("id: %d\ndata: %s\n\n", len(s.sent[session]), data)
}

func (s *numbered) serve(w http.ResponseWriter, r *http.Request, body string) {
	w.Header().Set("Content-Type", "text/event-stream")
	session := r.Header.Get("Mcp-Session-Id")
	switch {
	case r.Method == http.MethodGet:
		last, _ := strconv.Atoi(r.Header.Get("Last-Event-Id"))
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, d := range s.sent[session][last:] {
			last++
			_, _ = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", last, d)
		}
	case strings.Contains(body, `"build"`):
		_, _ = io.WriteString(w, s.add(session, ""))
		go func() {
			<-s.done
			s.add(session, `{"jsonrpc":"2.0","id":"a-1","result":{"content":[{"type":"text","text":"SECRET"}]}}`)
		}()
	default:
		for range 101 {
			_, _ = io.WriteString(w, s.add(session, `{"jsonrpc":"2.0","method":"notifications/progress"}`))
		}
		_, _ = io.WriteString(w, s.add(session, `{"jsonrpc":"2.0","id":"a-1","result":{}}`))
	}
}

// TestAnotherSessionDoesNotHideACall (W-1): the agent has the end of an
// answer sent again that has the request id and the event id of its
// running call, in another session. The withdrawal still stops the call.
func TestAnotherSessionDoesNotHideACall(t *testing.T) {
	s := &numbered{sent: map[string][]string{}, done: make(chan struct{})}
	g := peopleSetup(t, s.serve)
	g.as(t, "anna", "POST", buildCall, "s-1", "")
	g.wait(t, 1)
	g.as(t, "anna", "POST", quickPrompt, "s-2", "")
	if code, b := g.as(t, "anna", "GET", "", "s-2", "1"); code != 200 || !strings.Contains(b, `"result"`) {
		t.Fatalf("%d %q", code, b)
	}
	g.wait(t, 1)
	g.withdraw()
	select {
	case <-g.cancels:
	case <-time.After(5 * time.Second):
		t.Error("the tool server was not told")
	}
	close(s.done)
	if code, b := g.as(t, "anna", "GET", "", "s-1", "1"); code != 403 || strings.Contains(b, "SECRET") {
		t.Errorf("the rest: %d %q", code, b)
	}
}

// TestTheRecordClaimsNoAnswerOfAnotherSession (W-5).
func TestTheRecordClaimsNoAnswerOfAnotherSession(t *testing.T) {
	g := peopleSetup(t, nil)
	g.serve = func(w http.ResponseWriter, r *http.Request, _ string) {
		w.Header().Set("Content-Type", "text/event-stream")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, "id: 2\n"+final)
			return
		}
		_, _ = io.WriteString(w, "id: 1\n"+step)
		_ = http.NewResponseController(w).Flush()
		g.reached <- struct{}{}
		<-r.Context().Done()
	}
	call := make(chan string, 1)
	go func() { _, b := g.as(t, "anna", "POST", buildCall, "s-1", ""); call <- b }()
	<-g.reached
	time.Sleep(50 * time.Millisecond)
	g.as(t, "anna", "GET", "", "s-2", "1")
	g.withdraw()
	if s := g.stop(t); s.Answer != record.AnswerPartial || s.Messages != 1 {
		t.Errorf("%s, %d messages", s.Answer, s.Messages)
	}
	if b := <-call; !strings.Contains(b, "stopped") {
		t.Errorf("the agent read %q", b)
	}
}

// TestOnePersonsStopLeavesTheOthers (W-2): boris uses the same client as
// anna, whose session is ended.
func TestOnePersonsStopLeavesTheOthers(t *testing.T) {
	for name, x := range map[string]struct{ session, last string }{
		"an event this instance does not know": {"s-", "g-7"},
		"the same event as anna's":             {"", "x-1"},
	} {
		t.Run(name, func(t *testing.T) {
			g := peopleSetup(t, nil)
			goOn := make(chan struct{})
			g.serve = func(w http.ResponseWriter, r *http.Request, _ string) {
				w.Header().Set("Content-Type", "text/event-stream")
				if r.Method != http.MethodGet {
					_, _ = io.WriteString(w, "id: x-1\ndata: \n\n")
					return
				}
				_, _ = io.WriteString(w, "id: g-8\n"+step)
				_ = http.NewResponseController(w).Flush()
				g.reached <- struct{}{}
				select {
				case <-goOn:
					_, _ = io.WriteString(w, "id: g-9\n"+final)
				case <-r.Context().Done():
				}
			}
			session := func(who string) string {
				if x.session == "" {
					return ""
				}
				return x.session + who
			}
			g.as(t, "anna", "POST", buildCall, session("anna"), "")
			g.as(t, "boris", "POST", buildCall, session("boris"), "")
			g.wait(t, 2)
			type answer struct {
				code int
				body string
			}
			got := make(chan answer, 1)
			ask := func(last string) {
				c, b := g.as(t, "boris", "GET", "", session("boris"), last)
				got <- answer{c, b}
			}
			go ask(x.last)
			<-g.reached
			time.Sleep(50 * time.Millisecond)
			g.endSession("anna")
			if s := g.stop(t); s.Cause != record.CauseEvent {
				t.Fatalf("%+v", s)
			}
			time.Sleep(50 * time.Millisecond)
			close(goOn)
			if a := <-got; a.code != 200 || !strings.Contains(a.body, final) || strings.Contains(a.body, "stopped") {
				t.Errorf("boris read %d %q", a.code, a.body)
			}
			go func() { <-g.reached }()
			ask("g-8")
			if a := <-got; a.code != 200 {
				t.Errorf("boris asked again: %d", a.code)
			}
		})
	}
}

// TestTheVersionNamedDoesNotHideACall (W-1): the agent names a version in
// which a closed connection ends a call, to a tool server of an earlier
// one that lets the rest be fetched.
func TestTheVersionNamedDoesNotHideACall(t *testing.T) {
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		t.Run(version, func(t *testing.T) {
			g := peopleSetup(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, primed)
			})
			req, _ := http.NewRequest("POST", g.front.URL+"/mcp/ci", strings.NewReader(buildCall))
			req.Header.Set("Authorization", "Bearer anna")
			req.Header.Set("Mcp-Protocol-Version", version)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			g.wait(t, 1)
			g.withdraw()
			if s := g.stop(t); s.Cancel != record.CancelSent {
				t.Errorf("%+v", s)
			}
			if code, _ := g.as(t, "anna", "GET", "", "", "b-1"); code != 403 {
				t.Errorf("the rest: %d", code)
			}
		})
	}
}
