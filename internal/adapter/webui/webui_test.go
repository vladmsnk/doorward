package webui

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/audit"
	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	"github.com/vladmsnk/doorward/internal/app/rules"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type props struct {
	mu sync.Mutex
	m  []rules.Proposal
}

func (p *props) Save(_ context.Context, x rules.Proposal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m = append(p.m, x)
	return nil
}
func (p *props) Get(context.Context, string) (rules.Proposal, error) {
	return rules.Proposal{}, errors.New("none")
}
func (p *props) List(context.Context) ([]rules.Proposal, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]rules.Proposal(nil), p.m...), nil
}
func (p *props) SetStatus(context.Context, string, string) error { return nil }

var t0 = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

type rig struct {
	srv  *httptest.Server
	anna ed25519.PrivateKey
	r    *rules.Rules
}

func setup(t *testing.T) rig {
	t.Helper()
	anna := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	pub := base64.RawURLEncoding.EncodeToString(anna.Public().(ed25519.PublicKey))
	store := &memstore.Store{}
	j := journal.New(store, func() time.Time { return t0 })
	ctx := context.Background()
	cat, _ := catalog.Load(ctx, j)
	pr := &props{}
	r, err := rules.Load(ctx, j, cat, pr, rules.Config{Trust: []record.TrustKey{{KID: "anna", Role: "human", Classes: []string{"widen"}, PublicKey: pub}},
		Servers: []string{"ci"}, ProposalTTL: time.Hour}, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	_ = j.Append(ctx, &record.Decision{Attempt: "a", Server: "ci", Method: "tools/call", Op: "<script>alert(1)</script>", Tier: "unconfirmed", Readable: true,
		Actor: record.Actor{Agent: `"><img src=x onerror=alert(1)>`, Grade: "asserted"}, Rules: r.Current().Version, Effect: "deny", Reason: "not_allowed", Forwarded: true})
	evil := "<script>alert(1)</script>"
	_ = j.Append(ctx, &record.Signal{JTI: evil, Issuer: evil, Event: "session-revoked", Subject: evil, Before: record.Time(t0), SHA256: strings.Repeat("a", 64)})
	_ = j.Append(ctx, &record.Stop{Attempt: "a", Action: record.Stopped, Cause: record.CauseEvent, Source: evil, Rules: r.Current().Version, Reason: record.ReasonTokenRevoked,
		Withdrawn: record.Time(t0), At: record.Time(t0), MS: 42, Connection: record.ConnClosed, Cancel: record.CancelSent, Answer: record.AnswerNone})
	running := func() []gateway.Running {
		return []gateway.Running{
			{Seq: 2, Actor: record.Actor{Agent: `"><img src=x onerror=alert(1)>`}, Server: "ci", Op: "<script>alert(1)</script>", Object: "<script>alert(1)</script>", Started: t0.Add(-90 * time.Second), Waiting: true},
			{Server: "ci", Op: "tail_log", Started: t0, Messages: 7, Answering: true},
		}
	}
	h, err := New(audit.New(j, cat, r, pr, running, func() time.Time { return t0 }), "secret")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return rig{srv: srv, anna: anna, r: r}
}

func get(t *testing.T, url string, auth bool) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	if auth {
		req.SetBasicAuth("doorward", "secret")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestNeedsPassword(t *testing.T) {
	r := setup(t)
	if code, _ := get(t, r.srv.URL+"/", false); code != 401 {
		t.Fatalf("no password: %d", code)
	}
}

func TestEveryPageRendersAndEscapes(t *testing.T) {
	r := setup(t)
	for _, path := range []string{"/", "/running", "/withdrawals", "/withdrawals/3", "/withdrawals/4", "/calls", "/record/2", "/catalog", "/rules", "/proposals", "/verify", "/style.css"} {
		code, body := get(t, r.srv.URL+path, true)
		if code != 200 {
			t.Fatalf("%s: %d %s", path, code, body)
		}
		if strings.Contains(body, "<script>alert") || strings.Contains(body, "<img src=x") {
			t.Fatalf("%s: an agent-controlled string was not escaped (P-3)", path)
		}
	}
	for _, path := range []string{"/record/999", "/withdrawals/999", "/withdrawals/2", "/withdrawals/x"} {
		if code, _ := get(t, r.srv.URL+path, true); code != 404 {
			t.Fatalf("%s: %d", path, code)
		}
	}
	if _, body := get(t, r.srv.URL+"/withdrawals/3", true); !strings.Contains(body, "stopped after 42 ms") || !strings.Contains(body, "may ignore") {
		t.Fatal(body)
	}
	if _, body := get(t, r.srv.URL+"/verify", true); !strings.Contains(body, "All 4 records verify") {
		t.Fatal(body)
	}
	if _, body := get(t, r.srv.URL+"/running", true); !strings.Contains(body, "1m30s") || !strings.Contains(body, "no answer yet, no open connection") || !strings.Contains(body, "not written") || !strings.Contains(body, `<td class="n">7</td>`) {
		t.Fatal(body)
	}
	if _, body := get(t, r.srv.URL+"/export", true); strings.Count(body, "\n") != 4 {
		t.Fatal(body)
	}
}

func post(t *testing.T, r rig, form url.Values, origin string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", r.srv.URL+"/proposals/submit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("doorward", "secret")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func token(t *testing.T, r rig) string {
	_, body := get(t, r.srv.URL+"/proposals", true)
	i := strings.Index(body, `name="token" value="`)
	if i < 0 {
		t.Fatal("no token on the page")
	}
	rest := body[i+len(`name="token" value="`):]
	return rest[:strings.Index(rest, `"`)]
}

func TestSubmitForm(t *testing.T) {
	r := setup(t)
	p := patch.Patch{Type: patch.Type, Class: patch.Widen, Issued: t0.Format(time.RFC3339),
		Rules: []policy.Rule{{Agent: "deploy-bot", Server: "ci", Ops: []string{"getJobs"}, Effect: policy.Allow}}}
	payload, _ := patch.Encode(p)
	jws := patch.Sign(payload, "anna", r.anna)
	tok := token(t, r)
	if code, _ := post(t, r, url.Values{"jws": {jws}, "token": {"wrong"}}, r.srv.URL); code != 403 {
		t.Fatal("wrong token accepted")
	}
	if code, _ := post(t, r, url.Values{"jws": {jws}, "token": {tok}}, "https://evil.example"); code != 403 {
		t.Fatal("cross-site form accepted")
	}
	if code, _ := post(t, r, url.Values{"jws": {jws}, "token": {tok}}, ""); code != 403 {
		t.Fatal("form without origin accepted")
	}
	if len(r.r.Active()) != 0 {
		t.Fatal("a refused form changed the rules")
	}
	code, body := post(t, r, url.Values{"jws": {jws}, "token": {tok}}, r.srv.URL)
	if code != 200 || !strings.Contains(body, "accepted") || len(r.r.Active()) != 1 {
		t.Fatalf("%d %s", code, body)
	}
}
