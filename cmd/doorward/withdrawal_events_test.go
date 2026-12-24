package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// eventStream is the one event stream of a testIDP. An event stays until
// a receiver answers it.
type eventStream struct {
	mu      sync.Mutex
	exists  bool
	pending map[string]string
	acked   []string
	refused map[string]string
}

func (i *testIDP) transmit(w http.ResponseWriter, r *http.Request) {
	id, secret, basic := r.BasicAuth()
	if i.down.Load() || (basic && (id != "doorward" || secret != providerSecret)) || (!basic && r.URL.Path != "/ssf" && r.Header.Get("Authorization") != "Bearer access") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	s := &i.stream
	s.mu.Lock()
	defer s.mu.Unlock()
	stream := fmt.Sprintf(`{"stream_id":"1","iss":%q,"aud":["doorward/1"],"events_delivered":[%q,%q,%q],"delivery":{"method":"urn:ietf:rfc:8936","endpoint_url":%q}}`,
		i.srv.URL, eventURI(identity.SessionRevoked), eventURI(identity.AccountDisabled), eventURI(identity.AccountPurged), i.srv.URL+"/poll")
	switch r.Method + " " + r.URL.Path {
	case "GET /ssf":
		fmt.Fprintf(w, `{"issuer":%q,"configuration_endpoint":%q,"default_subjects":"ALL"}`, i.srv.URL, i.srv.URL+"/streams")
	case "POST /token":
		_, _ = io.WriteString(w, `{"access_token":"access"}`)
	case "GET /streams":
		if !s.exists {
			stream = ""
		}
		fmt.Fprintf(w, "[%s]", stream)
	case "POST /streams":
		s.exists = true
		_, _ = io.WriteString(w, stream)
	case "POST /poll":
		var ask struct {
			Ack     []string `json:"ack"`
			SetErrs map[string]struct {
				Err string `json:"err"`
			} `json:"setErrs"`
		}
		_ = json.NewDecoder(r.Body).Decode(&ask)
		for _, id := range ask.Ack {
			delete(s.pending, id)
			s.acked = append(s.acked, id)
		}
		for id, e := range ask.SetErrs {
			delete(s.pending, id)
			s.refused[id] = e.Err
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"sets": s.pending, "moreAvailable": false})
	}
}

func eventURI(name string) string {
	for uri, n := range identity.EventTypes {
		if n == name {
			return uri
		}
	}
	panic(name)
}

func newEventIDP(t *testing.T) *testIDP {
	idp := newIDP(t)
	idp.events = true
	idp.stream.pending, idp.stream.refused = map[string]string{}, map[string]string{}
	return idp
}

// send puts a signed event in the stream.
func (i *testIDP) send(id string, by *testIDP, change map[string]any, name string, subject map[string]any) {
	claims := map[string]any{"iss": i.srv.URL, "aud": "doorward/1", "iat": time.Now().Unix(), "jti": id, "sub_id": subject,
		"events": map[string]any{eventURI(name): map[string]any{"event_timestamp": time.Now().Unix()}}}
	maps.Copy(claims, change)
	tok, err := identity.SignTyped("secevent+jwt", claims, "RS256", "k1", by.key)
	if err != nil {
		panic(err)
	}
	i.stream.mu.Lock()
	defer i.stream.mu.Unlock()
	i.stream.pending[id] = tok
}

func (i *testIDP) answered(id string) (acked bool, refused string) {
	i.stream.mu.Lock()
	defer i.stream.mu.Unlock()
	for _, x := range i.stream.acked {
		acked = acked || x == id
	}
	return acked, i.stream.refused[id]
}

func session(sid string) map[string]any { return map[string]any{"format": "opaque", "id": sid} }

func (i *testIDP) anna() map[string]any {
	return map[string]any{"format": "iss_sub", "iss": i.srv.URL, "sub": "anna@example.com"}
}

const ciAudience = "http://doorward.test/mcp/ci"

// TestA10EndedSessionStopsTheCall, here and on another instance; the
// person's other session works on.
func TestA10EndedSessionStopsTheCall(t *testing.T) {
	ci := newStepCI(t, time.Second)
	idp := newEventIDP(t)
	e := startOn(t, idp, ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	other := e.launch()
	of := func(sid string) string {
		return idp.tokenOf(ciAudience, time.Hour, map[string]any{"client_id": "deploy-bot", "sid": sid})
	}
	first, second, unharmed := e.long(of("s-1")), other.long(of("s-1")), e.long(of("s-2"))
	at := time.Now()
	idp.send("evt-1", idp, nil, identity.SessionRevoked, map[string]any{"format": "complex", "user": idp.anna(), "session": session("s-1")})
	for range 2 {
		end := <-ci.ended
		if d := end.at.Sub(at); end.finished || d > 5*time.Second {
			t.Fatalf("finished %v, after %v", end.finished, d)
		} else {
			t.Logf("stopped at the tool server after %v", d.Round(time.Millisecond))
		}
	}
	for _, c := range []*longCall{first, second} {
		if text := c.wait(t); !strings.Contains(text, "stopped (revoked), record ") || strings.Contains(text, "pending") {
			t.Errorf("%q", text)
		}
	}
	for _, x := range []*e2e{e, other} {
		if code, _ := x.raw("Bearer "+of("s-1"), nextBuild); code != 401 {
			t.Errorf("a new call in the ended session: %d", code)
		}
	}
	if end := <-ci.ended; !end.finished || unharmed.wait(t) != "built" {
		t.Error("the person's other session was stopped (W-2)")
	}
	stops := e.stops()
	if len(stops) != 2 {
		t.Fatalf("%d stops", len(stops))
	}
	for _, s := range stops {
		if s.Cause != "event" || s.Source != "evt-1" || s.Reason != "token_revoked" {
			t.Errorf("%+v", s)
		}
	}
	if acked, _ := idp.answered("evt-1"); !acked {
		t.Error("the event was not acknowledged")
	}
	e.checkJournal()
}

// TestA10DisabledAccountStopsTheCall: the person's older tokens end; one
// issued later is not affected.
func TestA10DisabledAccountStopsTheCall(t *testing.T) {
	ci := newStepCI(t, time.Second)
	idp := newEventIDP(t)
	e := startOn(t, idp, ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	token := e.token("deploy-bot", "ci", time.Hour)
	c := e.long(token)
	at := time.Now()
	idp.send("evt-1", idp, nil, identity.AccountDisabled, idp.anna())
	rec := e.mustStopFor(ci, c, at, 5*time.Second, "revoked")
	if rec["cause"] != "event" {
		t.Errorf("%v", rec)
	}
	if code, _ := e.raw("Bearer "+token, nextBuild); code != 401 {
		t.Errorf("a new call with the old token: %d", code)
	}
	later := idp.tokenOf(ciAudience, time.Hour, map[string]any{"client_id": "deploy-bot", "iat": time.Now().Unix() + 5})
	if code, _ := e.raw("Bearer "+later, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); code != 200 {
		t.Errorf("a token issued after the event: %d", code)
	}
	noIat := idp.tokenOf(ciAudience, time.Hour, map[string]any{"client_id": "deploy-bot", "iat": nil})
	if code, _ := e.raw("Bearer "+noIat, nextBuild); code != 401 {
		t.Errorf("a token without iat: %d", code)
	}
	e.checkJournal()
	restarted := e.launch()
	if code, _ := restarted.raw("Bearer "+token, nextBuild); code != 401 {
		t.Errorf("after a restart the old token works again: %d", code)
	}
}

// TestA11ForgedMisaddressedRepeated: nothing stops, and each rejection is
// in the log and told to the provider.
func TestA11ForgedMisaddressedRepeated(t *testing.T) {
	ci := newStepCI(t, 700*time.Millisecond)
	idp, forger := newEventIDP(t), newIDP(t)
	e := startOn(t, idp, ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	idp.send("evt-0", idp, map[string]any{"iat": time.Now().Unix() - 90}, identity.AccountDisabled, idp.anna())
	eventually(t, 5*time.Second, "the first event is acknowledged", func() bool { acked, _ := idp.answered("evt-0"); return acked })
	c := e.long(e.token("deploy-bot", "ci", time.Hour))
	anna := idp.anna()
	idp.send("forged", forger, nil, identity.AccountDisabled, anna)
	idp.send("misaddressed", idp, map[string]any{"aud": "someone/else"}, identity.AccountDisabled, anna)
	idp.send("foreign", idp, map[string]any{"iss": "https://evil.example"}, identity.AccountDisabled, anna)
	idp.send("again", idp, map[string]any{"jti": "evt-0"}, identity.AccountDisabled, anna)
	e.mustFinish(ci, c)
	for id, want := range map[string]string{"forged": "authentication_failed", "misaddressed": "invalid_audience", "foreign": "invalid_issuer"} {
		if _, got := idp.answered(id); got != want {
			t.Errorf("%s: the provider was told %q, want %q", id, got, want)
		}
	}
	if acked, _ := idp.answered("again"); !acked {
		t.Error("the repeated event was not acknowledged")
	}
	for _, id := range []string{"forged", "misaddressed", "foreign", "again"} {
		if !strings.Contains(e.log.String(), "security event rejected, nothing was stopped for it\" id="+id+" ") {
			t.Errorf("no log line for %s:\n%s", id, e.log.String())
		}
	}
	if n := len(e.stops()); n != 0 {
		t.Errorf("%d stops", n)
	}
	e.checkJournal()
}

// signalsFrom appends events about other people, as months of them leave
// them, and last the one that disabled anna.
func (e *e2e) signalsFrom(n int) {
	e.t.Helper()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, e.dsn)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = c.Close(ctx) }()
	var seq int64
	var hash string
	if err := c.QueryRow(ctx, "SELECT seq, hash FROM doorward_journal ORDER BY seq DESC LIMIT 1").Scan(&seq, &hash); err != nil {
		e.t.Fatal(err)
	}
	i := 0
	_, err = c.CopyFrom(ctx, pgx.Identifier{"doorward_journal"}, []string{"seq", "kind", "hash", "line"}, pgx.CopyFromFunc(func() ([]any, error) {
		if i++; i > n {
			return nil, nil
		}
		s := &record.Signal{JTI: fmt.Sprint("old-", i), Issuer: e.idp.srv.URL, Event: identity.SessionRevoked, Session: fmt.Sprint("s-", i), Before: record.Time(time.Now()), SHA256: record.HashOf(nil)}
		if i == n {
			s.Event, s.Session, s.Subject, s.Before = identity.AccountDisabled, "", "anna@example.com", record.Time(time.Now().Add(time.Minute))
		}
		line, err := record.Seal(s, seq, hash, time.Now())
		seq, hash = s.Seq, s.Hash
		return []any{s.Seq, s.Kind, s.Hash, string(line)}, err
	}))
	if err != nil {
		e.t.Fatal(err)
	}
}

// TestARestartForgetsNoEvent (W-1), however many there are.
func TestARestartForgetsNoEvent(t *testing.T) {
	ci := newStepCI(t, time.Second)
	idp := newEventIDP(t)
	e := startOn(t, idp, ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	token := e.token("deploy-bot", "ci", time.Hour)
	e.cancel()
	e.signalsFrom(40_000)
	again := e.launch()
	for range 20 {
		req, _ := http.NewRequest("POST", again.front+"/mcp/ci", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if _ = resp.Body.Close(); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%d right after a restart, with a disabled account's token", resp.StatusCode)
		}
	}
}
