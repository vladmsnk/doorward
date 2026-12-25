package ssf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vladmsnk/doorward/internal/app/standing"
	"github.com/vladmsnk/doorward/internal/domain/identity"
)

const (
	revoked  = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	disabled = "https://schemas.openid.net/secevent/risc/event-type/account-disabled"
)

// provider answers as Keycloak 26.8.4 does. A test changes its answers.
type provider struct {
	t        *testing.T
	srv      *httptest.Server
	metadata string
	streams  string
	created  string
	sets     string
	status   map[string]int // by path
	tokens   int
	expired  string // an access token no longer accepted
	log      strings.Builder
	asked    []string
	bodies   []string
}

func newProvider(t *testing.T) *provider {
	p := &provider{t: t, status: map[string]int{}, streams: "[]", sets: `{}`}
	p.srv = httptest.NewServer(p)
	t.Cleanup(p.srv.Close)
	p.metadata = fmt.Sprintf(`{"issuer":"https://idp.example","configuration_endpoint":"%s/streams","critical_subject_members":["user"],"default_subjects":"NONE"}`, p.srv.URL)
	p.created = p.stream("urn:ietf:rfc:8936", p.srv.URL+"/poll", `["doorward/1"]`, revoked)
	return p
}

func (p *provider) stream(method, poll, audience, delivered string) string {
	return fmt.Sprintf(`{"stream_id":"1","iss":"https://idp.example","aud":%s,"events_delivered":[%q],"delivery":{"method":%q,"endpoint_url":%q},"default_subjects":"ALL"}`, audience, delivered, method, poll)
}

func (p *provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p.asked = append(p.asked, r.Method+" "+r.URL.Path)
	p.bodies = append(p.bodies, string(body))
	auth := r.Header.Get("Authorization")
	switch r.URL.Path {
	case "/token":
		id, secret, _ := r.BasicAuth()
		if id != "door" || secret != "s%26cret" || string(body) != "grant_type=client_credentials&scope=ssf.read+ssf.manage" { //nolint:gosec // test values
			p.t.Errorf("token request %q as %s:%s", body, id, secret)
		}
		p.tokens++
		fmt.Fprintf(w, `{"access_token":"t%d","expires_in":300}`, p.tokens)
		return
	case "/metadata":
		if auth != "" {
			p.t.Error("the metadata request carries a credential")
		}
	default:
		if auth == p.expired || !strings.HasPrefix(auth, "Bearer t") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	if s := p.status[r.URL.Path]; s != 0 {
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(s)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /metadata":
		_, _ = io.WriteString(w, p.metadata)
	case "GET /streams":
		_, _ = io.WriteString(w, p.streams)
	case "POST /streams":
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, p.created)
	case "POST /poll":
		if r.Header.Get("Content-Language") == "" {
			p.t.Error("descriptions without their language")
		}
		_, _ = io.WriteString(w, `{"sets":`+p.sets+`,"moreAvailable":false}`)
	default:
		p.t.Errorf("unexpected %s %s", r.Method, r.URL)
	}
}

func (p *provider) client() *Client {
	return New(Config{Issuer: "https://idp.example", MetadataURL: p.srv.URL + "/metadata", TokenURL: p.srv.URL + "/token", ClientID: "door", Secret: "s&cret"},
		http.DefaultClient, slog.New(slog.NewTextHandler(&p.log, nil)))
}

func TestItCreatesAStreamAndPolls(t *testing.T) {
	p := newProvider(t)
	p.sets = `{"e1":"signed"}`
	c := p.client()
	b, err := c.Poll(context.Background(), standing.Answers{})
	if err != nil || len(b.Events) != 1 || b.Events["e1"] != "signed" || b.Stream.Audience[0] != "doorward/1" || b.Stream.Critical[0] != "user" {
		t.Fatalf("%+v %v", b, err)
	}
	if got := strings.Join(p.asked, ", "); got != "GET /metadata, POST /token, GET /streams, POST /streams, POST /poll" {
		t.Fatal(got)
	}
	for _, want := range []string{revoked, disabled, "account-purged", `"method":"urn:ietf:rfc:8936"`} {
		if !strings.Contains(p.bodies[3], want) {
			t.Errorf("the stream is created without %s: %s", want, p.bodies[3])
		}
	}
	refused := map[string]error{"e2": identity.ErrAudience, "e3": identity.ErrIssuer, "e4": identity.ErrKid, "e5": identity.ErrSignature, "e6": identity.ErrEventSubject}
	if _, err := c.Poll(context.Background(), standing.Answers{Done: []string{"e1"}, Refused: refused}); err != nil {
		t.Fatal(err)
	}
	var sent struct {
		Ack     []string
		SetErrs map[string]struct{ Err, Description string }
		Now     bool `json:"returnImmediately"`
	}
	if err := json.Unmarshal([]byte(p.bodies[len(p.bodies)-1]), &sent); err != nil || len(sent.Ack) != 1 || sent.Ack[0] != "e1" || !sent.Now {
		t.Fatalf("%+v %v", sent, err)
	}
	for id, want := range map[string]string{"e2": "invalid_audience", "e3": "invalid_issuer", "e4": "invalid_key", "e5": "authentication_failed", "e6": "invalid_request"} {
		if got := sent.SetErrs[id]; got.Err != want || got.Description == "" {
			t.Errorf("%s: %+v, want %s", id, got, want)
		}
	}
	if len(p.asked) != 6 {
		t.Errorf("%v", p.asked)
	}
}

func TestItUsesTheStreamItHas(t *testing.T) {
	p := newProvider(t)
	p.streams = "[" + p.stream("urn:ietf:rfc:8936", p.srv.URL+"/poll", `"one"`, disabled) + "]"
	b, err := p.client().Poll(context.Background(), standing.Answers{})
	if err != nil || b.Stream.Audience[0] != "one" || strings.Contains(strings.Join(p.asked, " "), "POST /streams") {
		t.Fatalf("%+v %v %v", b, err, p.asked)
	}
	if !strings.Contains(p.log.String(), "not_delivered=\"[account-purged session-revoked]\"") {
		t.Errorf("the log does not say which events are missing: %s", p.log.String())
	}
}

func TestItSaysWhenNobodyIsIncluded(t *testing.T) {
	for _, own := range []string{`"default_subjects":"NONE"`, `"x":0`} {
		p := newProvider(t)
		p.created = strings.Replace(p.created, `"default_subjects":"ALL"`, own, 1)
		if _, err := p.client().Poll(context.Background(), standing.Answers{}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(p.log.String(), "level=WARN") {
			t.Errorf("no warning: %s", p.log.String())
		}
	}
}

func TestItRecovers(t *testing.T) {
	p := newProvider(t)
	c := p.client()
	poll := func() error { _, err := c.Poll(context.Background(), standing.Answers{}); return err }
	if err := poll(); err != nil {
		t.Fatal(err)
	}
	p.expired = "Bearer t1"
	if err := poll(); err != nil || p.tokens != 2 {
		t.Fatalf("an expired access token: %v, %d tokens", err, p.tokens)
	}
	p.status["/poll"] = 404
	if err := poll(); err == nil {
		t.Fatal("a stream that is gone gave no error")
	}
	p.status["/poll"] = 0
	p.asked = nil
	if err := poll(); err != nil || p.asked[0] != "GET /metadata" {
		t.Fatalf("a stream that is gone: %v %v", err, p.asked)
	}
	p.status["/poll"] = 401
	if err := poll(); !errors.As(err, new(statusError)) {
		t.Fatalf("refused for good: %v", err)
	}
}

// TestItReadsTheStreamAgain: an administrator may change it or make it
// anew at any time.
func TestItReadsTheStreamAgain(t *testing.T) {
	p := newProvider(t)
	c := p.client()
	poll := func(a standing.Answers) (standing.Batch, error) { return c.Poll(context.Background(), a) }
	if _, err := poll(standing.Answers{}); err != nil {
		t.Fatal(err)
	}
	p.streams = "[" + p.stream("urn:ietf:rfc:8936", p.srv.URL+"/poll", `"doorward/2"`, revoked) + "]"
	if b, err := poll(standing.Answers{Reread: true}); err != nil || b.Stream.Audience[0] != "doorward/2" {
		t.Fatalf("asked to: %+v %v", b, err)
	}
	for _, status := range []int{400, 403, 404, 410, 500} {
		p.status["/poll"] = status
		_, _ = poll(standing.Answers{})
		p.status["/poll"], p.asked = 0, nil
		if _, err := poll(standing.Answers{}); err != nil || p.asked[0] != "GET /metadata" {
			t.Errorf("after %d: %v %v", status, err, p.asked)
		}
	}
	if n := strings.Count(p.log.String(), "connected"); n != 2 {
		t.Errorf("%d lines in the log for two different streams:\n%s", n, p.log.String())
	}
}

func TestItRefuses(t *testing.T) {
	poll8936 := "urn:ietf:rfc:8936"
	cases := []struct {
		name   string
		change func(p *provider)
		want   string
	}{
		{"metadata of another issuer", func(p *provider) { p.metadata = strings.Replace(p.metadata, "idp.example", "evil.example", 1) }, "is of issuer"},
		{"a configuration endpoint elsewhere", func(p *provider) { p.metadata = strings.Replace(p.metadata, p.srv.URL, "http://evil.example", 1) }, "not on the metadata's host"},
		{"no configuration endpoint", func(p *provider) { p.metadata = `{"issuer":"https://idp.example"}` }, "not on the metadata's host"},
		{"a poll address elsewhere", func(p *provider) { p.created = p.stream(poll8936, "http://evil.example/poll", `"a"`, revoked) }, "not on the metadata's host"},
		{"a stream of another issuer", func(p *provider) { p.created = strings.Replace(p.created, "idp.example", "evil.example", 1) }, "is of issuer"},
		{"a stream without an audience", func(p *provider) { p.created = p.stream(poll8936, p.srv.URL+"/poll", `[]`, revoked) }, "no audience"},
		{"a stream of other events", func(p *provider) { p.created = p.stream(poll8936, p.srv.URL+"/poll", `"a"`, "other") }, "none of the events"},
		{"a stream that pushes", func(p *provider) {
			p.streams = "[" + p.stream("urn:ietf:rfc:8935", p.srv.URL+"/poll", `"a"`, revoked) + "]"
		}, "not one to poll"},
		{"redirected metadata", func(p *provider) { p.status["/metadata"] = 302 }, "answered 302"},
		{"a redirected poll", func(p *provider) { p.status["/poll"] = 307 }, "answered 307"},
		{"an answer that is not JSON", func(p *provider) { p.sets = "<html>" }, "invalid character"},
	}
	for _, x := range cases {
		p := newProvider(t)
		x.change(p)
		b, err := p.client().Poll(context.Background(), standing.Answers{})
		if err == nil || !strings.Contains(err.Error(), x.want) || len(b.Events) != 0 {
			t.Errorf("%s: %v, want %q", x.name, err, x.want)
		}
		if strings.Contains(fmt.Sprint(err), "cret") {
			t.Errorf("%s: the error shows a secret: %v", x.name, err)
		}
	}
}
