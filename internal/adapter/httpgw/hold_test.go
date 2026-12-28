package httpgw

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

const linksCall = `{"jsonrpc":"2.0","id":"a-1","method":"tools/call","params":{"name":"build","arguments":{}}}`

// described has the answers of build name projects, read by "open", which
// the agent may use on shop/web and below team, except in team/hr.
func described(t *testing.T, mode string, serve func(w http.ResponseWriter, r *http.Request, body string)) *stopRig {
	g := peopleSetup(t, serve)
	s := *g.rules.p.Load()
	c := s.Confirmations["ci\x00build"]
	c.Answers = []catalog.Answer{{Each: "[]", Object: []string{"project"}, As: "open"}}
	s.Confirmations = map[string]catalog.Confirmation{"ci\x00build": c}
	s.Modes = map[string]string{"ci": mode}
	s.Rules = append(s.Rules[:1:1],
		policy.Active{ID: "o/0", Rule: policy.Rule{Agent: "deploy-bot", People: []string{"anna"}, Server: "ci", Ops: []string{"open"}, Objects: []string{"shop/web", "team/*"}, Effect: policy.Allow}},
		policy.Active{ID: "d/0", Rule: policy.Rule{Agent: "*", Server: "ci", Ops: []string{"open"}, Objects: []string{"team/hr"}, Effect: policy.Deny}})
	g.rules.p.Store(&s)
	return g
}

func result(text string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":"a-1","result":{"content":[{"type":"text","text":%q}]}}`, text)
}

func says(contentType, body string) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, _ *http.Request, _ string) {
		w.Header().Set("Content-Type", contentType)
		_, _ = io.WriteString(w, body)
	}
}

func (g *stopRig) finding(t *testing.T) *record.Answer {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		for _, l := range g.store.Lines() {
			var o record.Outcome
			if record.DecodeAs(l, &o) == nil {
				return o.Answer
			}
		}
	}
	t.Fatal("no outcome")
	return nil
}

func TestWithheldAnswers(t *testing.T) {
	const mine, foreign = `[{"project":"shop/web"}]`, `[{"project":"shop/web"},{"project":"pay/secret-7"}]`
	event := func(s string) string { return "event: message\ndata: " + s + "\n\n" }
	for name, x := range map[string]struct {
		kind, body, reason, object, rule string
	}{
		"a foreign thing":       {"application/json", result(foreign), record.AnswerNotAllowed, "pay/secret-7", ""},
		"a denied thing":        {"application/json", result(`[{"project":"team/hr"}]`), record.AnswerNotAllowed, "team/hr", "d/0"},
		"in an event":           {"text/event-stream", event(result(foreign)), record.AnswerNotAllowed, "pay/secret-7", ""},
		"in an event, no end":   {"text/event-stream", "data: " + result(foreign), record.AnswerNotAllowed, "pay/secret-7", ""},
		"in a later event":      {"text/event-stream", event(result(mine)) + event(result(foreign)), record.AnswerNotAllowed, "pay/secret-7", ""},
		"under another id":      {"text/event-stream", event(strings.Replace(result(foreign), "a-1", "b-2", 1)), record.AnswerNotAllowed, "pay/secret-7", ""},
		"in structured content": {"application/json", strings.Replace(result(mine), `"result":{`, `"result":{"structuredContent":`+foreign+`,`, 1), record.AnswerNotAllowed, "pay/secret-7", ""},
		"in a batch":            {"application/json", "[" + result(foreign) + "]", catalog.AnswerNotRead, "", ""},
		"plain words":           {"application/json", result("the project pay/secret-7"), catalog.AnswerNotRead, "", ""},
		"no JSON at all":        {"text/plain", "secret-7", catalog.AnswerNotRead, "", ""},
		"too large":             {"application/json", result(strings.Repeat("secret-7", 600_000)), catalog.AnswerTooLarge, "", ""},
		"an event too large":    {"text/event-stream", "data: " + strings.Repeat("secret-7", 600_000), catalog.AnswerTooLarge, "", ""},
	} {
		g := described(t, policy.Enforce, says(x.kind, x.body))
		code, body := g.as(t, "anna", "POST", linksCall, "", "")
		if code != 200 || strings.Contains(body, "secret-7") || !strings.Contains(body, `doorward: answer withheld (`+x.reason+`), the call was carried out`) || !strings.Contains(body, `"id":"a-1"`) {
			t.Errorf("%s: %d %.300s", name, code, body)
		}
		if f := g.finding(t); f == nil || f.Effect != record.AnswerWithheld || f.Reason != x.reason || f.Object != x.object || f.Rule != x.rule {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

func TestAnswersPassedOnUnchanged(t *testing.T) {
	for name, x := range map[string]struct{ kind, body string }{
		"allowed":       {"application/json", "\n " + result(`[ {"project":"shop/web"}, {"project":"team/a/b"} ]`)},
		"none":          {"application/json", result(`[]`)},
		"an error":      {"application/json", `{"jsonrpc":"2.0","id":"a-1","result":{"isError":true,"content":[{"type":"text","text":"not found"}]}}`},
		"an event":      {"text/event-stream", ": hi\r\n\r\nid: 1\r\ndata: " + result(`[{"project":"shop/web"}]`) + "\r\n\r\n"},
		"a notice only": {"text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n"},
	} {
		g := described(t, policy.Enforce, says(x.kind, x.body))
		if code, body := g.as(t, "anna", "POST", linksCall, "", ""); code != 200 || body != x.body {
			t.Errorf("%s: %d %q", name, code, body)
		}
	}
}

// TestAnswerIsJudgedForThePerson: a grant for one person opens nothing for
// another, and the rules that count are those in force when it arrives.
func TestAnswerIsJudgedForThePerson(t *testing.T) {
	g := described(t, policy.Enforce, says("application/json", result(`[{"project":"shop/web"}]`)))
	if _, body := g.as(t, "boris", "POST", linksCall, "", ""); !strings.Contains(body, record.AnswerNotAllowed) {
		t.Fatal(body)
	}
	g.serve = func(w http.ResponseWriter, r *http.Request, body string) {
		now := g.rules.p.Load()
		g.change(now.Rules[0])
		says("application/json", result(`[{"project":"shop/web"}]`))(w, r, body)
	}
	if _, body := g.as(t, "anna", "POST", linksCall, "", ""); !strings.Contains(body, record.AnswerNotAllowed) {
		t.Fatal(body)
	}
}

func TestObservedAnswersPass(t *testing.T) {
	for _, kind := range []string{"application/json", "text/event-stream"} {
		sent := result(`[{"project":"pay/api"}]`)
		if kind != "application/json" {
			sent = "data: " + sent + "\n\n"
		}
		g := described(t, policy.Observe, says(kind, sent))
		if _, body := g.as(t, "anna", "POST", linksCall, "", ""); body != sent {
			t.Fatalf("%s: %q", kind, body)
		}
		if f := g.finding(t); f == nil || f.Effect != record.AnswerWouldWithhold || f.Object != "pay/api" {
			t.Fatalf("%s: %+v", kind, f)
		}
	}
}

// TestTheServersOwnRequestDoesNotWait: it may need the agent's answer
// before it gives its own.
func TestTheServersOwnRequestDoesNotWait(t *testing.T) {
	const question = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"elicitation/create\"}\n\n"
	asked := make(chan struct{})
	g := described(t, policy.Enforce, func(w http.ResponseWriter, r *http.Request, _ string) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, question)
		_ = http.NewResponseController(w).Flush()
		select {
		case <-asked:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "data: "+result(`[]`)+"\n\n")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", g.front.URL+"/mcp/ci", strings.NewReader(linksCall))
	req.Header.Set("Authorization", "Bearer anna")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	first := make([]byte, len(question))
	if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != question {
		t.Fatalf("%q %v", first, err)
	}
	close(asked)
	if rest, _ := io.ReadAll(resp.Body); !strings.Contains(string(rest), `"text":"[]"`) {
		t.Fatalf("%q", rest)
	}
}

func TestTheRestOfAnAnswerIsRefused(t *testing.T) {
	g := described(t, policy.Enforce, says("text/event-stream", "data: "+result(`[{"project":"pay/api"}]`)+"\n\n"))
	if code, body := g.as(t, "anna", "GET", "", "s-1", "7"); code != 403 || g.calls.Load() != 0 {
		t.Fatalf("%d %q", code, body)
	}
}
