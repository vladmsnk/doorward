package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// lastAuth is the Authorization header the fake CI server last saw.
var lastAuth atomic.Value

// fakeCI answers like an MCP server with a few CI tools.
func fakeCI(t *testing.T) *httptest.Server {
	tools := `[{"name":"getJobs","description":"List jobs","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},
	 {"name":"triggerBuild","description":"Trigger a build","inputSchema":{"type":"object","properties":{"jobFullName":{"type":"string"}}}},
	 {"name":"replayBuild","description":"Replay a Pipeline build with optionally modified script(s)","inputSchema":{"type":"object"}},
	 {"name":"brandNewTool","description":"Not in any profile","inputSchema":{"type":"object"}}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&m)
		lastAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		switch m.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-1")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"ci","version":"1"}}}`, m.ID)
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":%s}}`, m.ID, tools)
		default:
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"done"}]}}`, m.ID)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

type e2e struct {
	t      *testing.T
	idp    *testIDP
	dir    string
	config string
	dsn    string
	front  string
	ui     string
	log    *lines
	cancel context.CancelFunc
	done   chan error
}

// lines is a log that a test reads while it is written.
type lines struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func start(t *testing.T) *e2e { return startWith(t, nil) }

// startWith runs the gateway, verifying tokens of idp when it is set.
func startWith(t *testing.T, idp *testIDP) *e2e { return startOn(t, idp, fakeCI(t)) }

// startOn runs the gateway in front of a CI server.
func startOn(t *testing.T, idp *testIDP, ci *httptest.Server) *e2e {
	t.Helper()
	dsn := os.Getenv("DOORWARD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("DOORWARD_TEST_POSTGRES_DSN not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	schema := fmt.Sprintf("e2e_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	dsn += sep + "search_path=" + schema
	t.Setenv("E2E_DATABASE_URL", dsn)
	t.Setenv("E2E_CI_TOKEN", "upstream-secret")

	dir := t.TempDir()
	var keyLine bytes.Buffer
	if err := dispatch(ctx, []string{"keygen", "--kid", "anna", "--out", filepath.Join(dir, "anna.jwk")}, nil, &keyLine, slog.Default()); err != nil {
		t.Fatal(err)
	}
	identity := ""
	if idp != nil {
		t.Setenv("E2E_PROVIDER_SECRET", providerSecret)
		identity = `"identity":` + idp.config() + ","
	}
	cfg := fmt.Sprintf(`{"listen":"127.0.0.1:0","ui_listen":"127.0.0.1:0","public_url":"http://doorward.test","database_url_env":"E2E_DATABASE_URL",%s
	 "servers":[{"name":"ci","upstream":%q,"credential_env":"E2E_CI_TOKEN","credential_prefix":"Bearer "}],
	 "keys":[%s]}`, identity, ci.URL+"/mcp", strings.TrimSpace(keyLine.String()))
	path := filepath.Join(dir, "doorward.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return (&e2e{t: t, idp: idp, dir: dir, config: path, dsn: dsn}).launch()
}

// launch runs another instance with the same configuration and journal.
func (e *e2e) launch() *e2e {
	t := e.t
	t.Helper()
	conf, err := loadConfig(e.config)
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	e = &e2e{t: t, idp: e.idp, dir: e.dir, config: e.config, dsn: e.dsn, log: &lines{}, cancel: cancel, done: make(chan error, 1)}
	ready := make(chan string, 1)
	go func() {
		e.done <- serve(runCtx, conf, slog.New(slog.NewTextHandler(e.log, nil)), func(a map[string]string) { ready <- a["gateway"] + " " + a["ui"] })
	}()
	select {
	case addrs := <-ready:
		gw, ui, _ := strings.Cut(addrs, " ")
		e.front, e.ui = "http://"+gw, "http://"+ui
	case err := <-e.done:
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		if err := <-e.done; err != nil {
			t.Error(err)
		}
	})
	return e
}

func (e *e2e) call(agent, body string) (int, string) {
	e.t.Helper()
	return e.callOn("ci", agent, body)
}

func (e *e2e) callOn(server, agent, body string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.front+"/mcp/"+server, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+e.token(agent, server, time.Hour))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// token is a token of the test identity provider when there is one, and
// otherwise an unsigned token whose claims doorward only reads.
func (e *e2e) token(agent, server string, life time.Duration) string {
	if e.idp != nil {
		return e.idp.token(agent, "http://doorward.test/mcp/"+server, life)
	}
	claims, _ := json.Marshal(map[string]string{"sub": "anna@example.com", "client_id": agent})
	return "eyJhbGciOiJub25lIn0." + b64(claims) + ".AA"
}

func runCmd(args ...string) (string, error) {
	var out bytes.Buffer
	err := dispatch(context.Background(), args, strings.NewReader(""), &out, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return out.String(), err
}

func (e *e2e) cmd(stdin string, args ...string) string {
	e.t.Helper()
	var out bytes.Buffer
	if err := dispatch(context.Background(), args, strings.NewReader(stdin), &out, slog.Default()); err != nil {
		e.t.Fatalf("%v: %v", args, err)
	}
	return out.String()
}

// waitCatalog waits for the catalog record of a tools/list answer, which
// the gateway writes after it has streamed the answer back.
func (e *e2e) waitCatalog() {
	e.t.Helper()
	for i := 0; i < 50; i++ {
		if strings.Contains(e.cmd("", "export", "--config", e.config), `"kind":"catalog"`) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.t.Fatal("no catalog record")
}

func (e *e2e) decisions() []record.Decision {
	var out []record.Decision
	for _, l := range strings.Split(strings.TrimSpace(e.cmd("", "export", "--config", e.config)), "\n") {
		var d record.Decision
		if record.DecodeAs([]byte(l), &d) == nil {
			out = append(out, d)
		}
	}
	return out
}

// signSubmit signs and submits a patch with the CLI, as an operator
// would, and waits until the running gateway uses the new rule set.
func (e *e2e) signSubmit(patchJSON string) string {
	before := e.health()
	jws := e.cmd(patchJSON, "patch", "sign", "--key", filepath.Join(e.dir, "anna.jwk"))
	res := e.cmd(jws, "patch", "submit", "--config", e.config)
	for i := 0; i < 50 && e.health() == before; i++ {
		time.Sleep(100 * time.Millisecond)
	}
	return res
}

func (e *e2e) health() string {
	resp, err := http.Get(e.front + "/healthz")
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func TestEndToEndObserveThenRules(t *testing.T) {
	e := start(t)
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"claude-code"}}}`)
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	e.waitCatalog()
	status, body := e.call("deploy-bot", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`)
	if status != 200 || !strings.Contains(body, "done") {
		t.Fatalf("observe mode must forward: %d %s", status, body)
	}
	d := e.decisions()
	last := d[len(d)-1]
	if last.Effect != "deny" || last.Reason != "not_allowed" || !last.Forwarded || last.Tier != "unconfirmed" || last.Actor.Agent != "deploy-bot" {
		t.Fatalf("%+v", last)
	}

	settings := e.cmd("", "catalog", "draft", "--config", e.config, "--server", "ci", "--profile", "../../profiles/ci.json")
	if !strings.Contains(settings, `"object_arg": "jobFullName"`) || strings.Contains(settings, "brandNewTool") {
		t.Fatalf("catalog draft: %s", settings)
	}
	if res := e.signSubmit(settings); !strings.Contains(res, `"accepted"`) {
		t.Fatalf("settings: %s", res)
	}
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`)
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"replayBuild","arguments":{"jobFullName":"run-tests","mainScript":"x"}}}`)
	baseline := e.cmd("", "baseline", "draft", "--config", e.config, "--server", "ci")
	if !strings.Contains(baseline, `"run-tests"`) || strings.Contains(baseline, "replayBuild") {
		t.Fatalf("baseline draft must grant run-tests and leave replayBuild out: %s", baseline)
	}
	widen := fmt.Sprintf(`{"type":"doorward.patch.v1","class":"widen","issued":%q,"rules":[
	 {"agent":"deploy-bot","server":"ci","ops":["triggerBuild"],"objects":["run-tests"],"effect":"allow"}]}`, time.Now().UTC().Format(time.RFC3339))
	if res := e.signSubmit(widen); !strings.Contains(res, `"accepted"`) {
		t.Fatalf("widen: %s", res)
	}
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`)
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"deploy-prod"}}}`)
	d = e.decisions()
	ok, prod := d[len(d)-2], d[len(d)-1]
	if ok.Effect != "allow" || ok.Object != "run-tests" || prod.Effect != "deny" || prod.Object != "deploy-prod" || !prod.Forwarded {
		t.Fatalf("%+v\n%+v", ok, prod)
	}

	e.call("support-bot", `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`)
	if other := e.decisions(); other[len(other)-1].Effect != "deny" || other[len(other)-1].Actor.Agent != "support-bot" {
		t.Fatalf("a rule for deploy-bot opened a call for support-bot: %+v", other[len(other)-1])
	}

	enforce := fmt.Sprintf(`{"type":"doorward.patch.v1","class":"settings","issued":%q,"modes":[{"server":"ci","mode":"enforce"}]}`, time.Now().UTC().Format(time.RFC3339))
	if res := e.signSubmit(enforce); !strings.Contains(res, `"accepted"`) {
		t.Fatalf("enforce: %s", res)
	}
	status, body = e.call("deploy-bot", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`)
	if status != 200 || !strings.Contains(body, "identity_not_verified") {
		t.Fatalf("enforce without a verified identity must refuse: %s", body)
	}
	resp, err := http.Get(e.ui + "/calls")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(page), "deploy-prod") {
		t.Fatalf("calls page: %d", resp.StatusCode)
	}
	if out := e.cmd("", "verify", "--config", e.config); !strings.HasPrefix(out, "ok: ") {
		t.Fatal(out)
	}
	export := filepath.Join(e.dir, "export.jsonl")
	_ = os.WriteFile(export, []byte(e.cmd("", "export", "--config", e.config)), 0o600)
	if out := e.cmd("", "verify", "--file", export); !strings.HasPrefix(out, "ok: ") {
		t.Fatal(out)
	}
	if strings.Contains(e.cmd("", "export", "--config", e.config), "upstream-secret") {
		t.Fatal("the upstream credential is in the journal")
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// setupCI confirms the catalog from the profile and grants
// deploy-bot its usual work, as a person would before turning the
// guardian on.
func (e *e2e) setupCI() {
	e.t.Helper()
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	e.waitCatalog()
	settings := e.cmd("", "catalog", "draft", "--config", e.config, "--server", "ci", "--profile", "../../profiles/ci.json")
	if res := e.signSubmit(settings); !strings.Contains(res, `"accepted"`) {
		e.t.Fatalf("settings: %s", res)
	}
	grant := fmt.Sprintf(`{"type":"doorward.patch.v1","class":"widen","issued":%q,"rules":[
	 {"agent":"deploy-bot","server":"ci","ops":["triggerBuild"],"objects":["run-tests"],"effect":"allow"},
	 {"agent":"deploy-bot","server":"ci","ops":["getJobs"],"effect":"allow"},
	 {"agent":"guardian","server":"doorward","ops":["journal_recent","rules_active","proposals_pending","propose_patch"],"effect":"allow"}]}`, time.Now().UTC().Format(time.RFC3339))
	if res := e.signSubmit(grant); !strings.Contains(res, `"accepted"`) {
		e.t.Fatalf("grant: %s", res)
	}
}

func TestGuardianProposesThroughTheGateway(t *testing.T) {
	e := startWith(t, newIDP(t))
	e.setupCI()
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"getJobs","arguments":{}}}`)
	for i := 0; i < 40; i++ {
		e.call("deploy-bot", fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`, 100+i))
	}
	t.Setenv("E2E_GUARDIAN_TOKEN", e.token("guardian", ToolServer, time.Hour))
	out := e.cmd("", "guardian", "--gateway", e.front, "--token-env", "E2E_GUARDIAN_TOKEN", "--once")
	if !strings.Contains(out, "burst deploy-bot ci triggerBuild: pending") {
		t.Fatalf("guardian: %q", out)
	}
	if again := e.cmd("", "guardian", "--gateway", e.front, "--token-env", "E2E_GUARDIAN_TOKEN", "--once"); strings.Contains(again, "burst") {
		t.Fatalf("a second run must not propose the same patch again: %q", again)
	}

	guardianCalls := 0
	for _, d := range e.decisions() {
		if d.Server == ToolServer && d.Actor.Agent == "guardian" {
			guardianCalls++
		}
	}
	if guardianCalls < 2 {
		t.Fatalf("the guardian's calls must be in the journal (R-11): %d", guardianCalls)
	}

	resp, err := http.Get(e.ui + "/proposals")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	start := strings.Index(string(page), "<pre>")
	end := strings.Index(string(page), "</pre>")
	if start < 0 || !strings.Contains(string(page), "No recorded call would change") && !strings.Contains(string(page), "With the patch") {
		t.Fatalf("proposals page: %s", page)
	}
	payload := html.UnescapeString(string(page[start+5 : end]))
	if res := e.signSubmit(payload); !strings.Contains(res, `"accepted"`) {
		t.Fatalf("signing the guardian's proposal: %s", res)
	}
	anonymous, _ := json.Marshal(map[string]string{"sub": "x", "client_id": "guardian"})
	t.Setenv("E2E_FORGED_TOKEN", "eyJhbGciOiJub25lIn0."+b64(anonymous)+".AA")
	if _, err := runCmd("guardian", "--gateway", e.front, "--token-env", "E2E_FORGED_TOKEN", "--once"); err == nil {
		t.Fatal("the tool server must refuse a guardian whose token is not verified")
	}
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":500,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`)
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":501,"method":"tools/call","params":{"name":"getJobs","arguments":{}}}`)
	d := e.decisions()
	build, jobs := d[len(d)-2], d[len(d)-1]
	if build.Effect != "deny" || build.Reason != "denied_by_rule" || jobs.Effect != "allow" {
		t.Fatalf("after the guardian's patch: %+v\n%+v", build, jobs)
	}
}

// testIDP is an identity provider with one RS256 key and a JWKS.
type testIDP struct {
	srv *httptest.Server
	key *rsa.PrivateKey
	// introspection makes doorward ask about tokens (RFC 7662), events
	// makes it listen for security events (Shared Signals).
	introspection, events bool
	down                  atomic.Bool
	revoked               sync.Map // agent
	stream                eventStream
	// written and issue, when set, stand for another provider: its
	// configuration and its tokens.
	written string
	issue   func() string
}

const providerSecret = "provider-secret"

// config is the identity member of doorward's configuration.
func (i *testIDP) config() string {
	if i.written != "" {
		return i.written
	}
	who := `"client_id":"doorward","client_secret_env":"E2E_PROVIDER_SECRET"`
	out := fmt.Sprintf(`{"issuer":%q,"jwks_url":%q`, i.srv.URL, i.srv.URL+"/jwks")
	if i.introspection {
		out += fmt.Sprintf(`,"introspection":{"url":%q,%s}`, i.srv.URL+"/introspect", who)
	}
	if i.events {
		out += fmt.Sprintf(`,"events":{"metadata_url":%q,"token_url":%q,%s}`, i.srv.URL+"/ssf", i.srv.URL+"/token", who)
	}
	return out + "}"
}

func newIDP(t *testing.T) *testIDP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &testIDP{key: key}
	idp.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/introspect":
			idp.introspect(w, r)
			return
		case "/ssf", "/token", "/streams", "/poll":
			idp.transmit(w, r)
			return
		}
		jwk, _ := identity.PublicJWK("k1", "RS256", key.Public())
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
	}))
	t.Cleanup(idp.srv.Close)
	return idp
}

func (i *testIDP) introspect(w http.ResponseWriter, r *http.Request) {
	id, secret, _ := r.BasicAuth()
	if i.down.Load() || id != "doorward" || secret != providerSecret {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	c, ok := identity.ReadUnverified(r.PostFormValue("token"))
	_, revoked := i.revoked.Load(c.ClientID)
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"active":%v}`, ok && !revoked && *c.Exp > float64(time.Now().Unix()))
}

func (i *testIDP) token(agent, audience string, life time.Duration) string {
	if i.issue != nil {
		return i.issue()
	}
	return i.tokenOf(audience, life, map[string]any{"client_id": agent})
}

// tokenOf issues a token with more or other claims.
func (i *testIDP) tokenOf(audience string, life time.Duration, more map[string]any) string {
	claims := map[string]any{"iss": i.srv.URL, "aud": audience, "sub": "anna@example.com",
		"iat": time.Now().Unix(), "exp": time.Now().Add(life).Unix()}
	maps.Copy(claims, more)
	tok, err := identity.Sign(claims, "RS256", "k1", i.key)
	if err != nil {
		panic(err)
	}
	return tok
}

func (e *e2e) raw(auth, body string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.front+"/mcp/ci", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("WWW-Authenticate")
}

func TestEnforceWithVerifiedIdentity(t *testing.T) {
	e := startWith(t, newIDP(t))
	build := func(job string) string {
		return `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"` + job + `"}}}`
	}
	if code, www := e.raw("", build("run-tests")); code != 401 || !strings.Contains(www, `resource_metadata="http://doorward.test/.well-known/oauth-protected-resource/mcp/ci"`) {
		t.Fatalf("no token: %d %q", code, www)
	}
	e.setupCI()
	enforce := fmt.Sprintf(`{"type":"doorward.patch.v1","class":"settings","issued":%q,"modes":[{"server":"ci","mode":"enforce"}]}`, time.Now().UTC().Format(time.RFC3339))
	if res := e.signSubmit(enforce); !strings.Contains(res, `"accepted"`) {
		t.Fatal(res)
	}
	if code, body := e.call("deploy-bot", build("run-tests")); code != 200 || !strings.Contains(body, "done") || lastAuth.Load() != "Bearer upstream-secret" {
		t.Fatalf("granted call: %d %s, upstream saw %v", code, body, lastAuth.Load())
	}
	refused := map[string]string{
		"ungranted object":      e.mustRefuse("deploy-bot", build("deploy-prod")),
		"ungranted agent":       e.mustRefuse("support-bot", build("run-tests")),
		"critical operation":    e.mustRefuse("deploy-bot", `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"replayBuild","arguments":{"jobFullName":"run-tests","mainScript":"x"}}}`),
		"unconfirmed tool":      e.mustRefuse("deploy-bot", `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"brandNewTool","arguments":{}}}`),
		"duplicate key smuggle": e.mustRefuse("deploy-bot", `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"getJobs","name":"replayBuild"}}`),
	}
	for name, body := range refused {
		if body == "" {
			t.Errorf("%s: forwarded", name)
		}
	}
	expired := e.idp.token("deploy-bot", "http://doorward.test/mcp/ci", -2*time.Minute)
	if code, www := e.raw("Bearer "+expired, build("run-tests")); code != 401 || !strings.Contains(www, `error="invalid_token"`) {
		t.Fatalf("expired token: %d %q", code, www)
	}
	other := e.idp.token("deploy-bot", "http://doorward.test/mcp/crm", time.Hour)
	if code, _ := e.raw("Bearer "+other, build("run-tests")); code != 401 {
		t.Fatalf("a token for another server: %d", code)
	}
	verified := 0
	for _, d := range e.decisions() {
		if d.Actor.Grade == "verified" && d.Enforced {
			verified++
		}
	}
	if verified < 6 {
		t.Fatalf("enforced decisions with verified identity: %d", verified)
	}
}

// mustRefuse sends a call that enforce mode must refuse without
// forwarding, and returns the refusal, or "" when it was forwarded.
func (e *e2e) mustRefuse(agent, body string) string {
	e.t.Helper()
	lastAuth.Store("")
	code, out := e.call(agent, body)
	if lastAuth.Load() != "" {
		return ""
	}
	if code != 200 && code != 400 {
		e.t.Fatalf("refusal status %d: %s", code, out)
	}
	return out
}

func TestTokensAsOktaIssuesThem(t *testing.T) {
	const jobs = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"getJobs","arguments":{}}}`
	idp := newIDP(t)
	idp.written = strings.TrimSuffix(idp.config(), "}") + `,"agent_claim":"cid"}`
	e := startWith(t, idp)
	raw, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}
	with := strings.Replace(string(raw), `"credential_prefix"`, `"audience":"api://tools","credential_prefix"`, 1)
	if err := os.WriteFile(e.config, []byte(with), 0o600); err != nil { //nolint:gosec // the test's own file
		t.Fatal(err)
	}
	e = e.launch()
	const url = "http://doorward.test/mcp/ci"
	for name, x := range map[string]struct {
		aud    string
		claims map[string]any
	}{
		"address as audience":    {url, map[string]any{"cid": "0oa1"}},
		"agent in another claim": {"api://tools", map[string]any{"client_id": "0oa1", "act": map[string]any{"sub": "0oa1"}}},
	} {
		code, www := e.raw("Bearer "+idp.tokenOf(x.aud, time.Hour, x.claims), jobs)
		if code != 401 || !strings.Contains(www, `error="invalid_token"`) {
			t.Errorf("%s: %d %q", name, code, www)
		}
	}
	good := map[string]any{"cid": "0oa1", "client_id": "other", "act": map[string]any{"sub": "other"}}
	if code, www := e.raw("Bearer "+idp.tokenOf("api://tools", time.Hour, good), jobs); code == 401 {
		t.Fatal(www)
	}
	d := e.decisions()
	if a := d[len(d)-1].Actor; a.Agent != "0oa1" || a.Principal != "anna@example.com" || a.Grade != identity.GradeVerified {
		t.Fatalf("%+v", a)
	}
	resp, err := http.Get(e.front + "/.well-known/oauth-protected-resource/mcp/ci")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var meta struct {
		Resource string `json:"resource"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil || meta.Resource != url {
		t.Fatalf("%v %+v", err, meta)
	}
}

// TestObserveWithCredential covers I-10a and, for a server without the
// setting, I-10.
func TestObserveWithCredential(t *testing.T) {
	const jobs = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"getJobs","arguments":{}}}`
	e := startWith(t, newIDP(t))
	token := e.token("report-bot", "ci", time.Hour)
	if e.raw("Bearer "+token, jobs); lastAuth.Load() != "Bearer "+token {
		t.Fatalf("without the setting the agent's own token goes on: %v", lastAuth.Load())
	}
	raw, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}
	with := strings.Replace(string(raw), `"credential_prefix"`, `"observe_with_credential":true,"credential_prefix"`, 1)
	if err := os.WriteFile(e.config, []byte(with), 0o600); err != nil { //nolint:gosec // the test's own file
		t.Fatal(err)
	}
	e = e.launch()
	lastAuth.Store("nothing")
	for _, auth := range []string{"", "Bearer junk", "Bearer " + e.token("report-bot", "crm", time.Hour), "Bearer " + e.token("report-bot", "ci", -time.Hour)} {
		if code, _ := e.raw(auth, jobs); code != 401 || lastAuth.Load() != "nothing" {
			t.Fatalf("without a verified token: %d, the server saw %v", code, lastAuth.Load())
		}
	}
	if code, _ := e.raw("Bearer "+token, jobs); code != 200 || lastAuth.Load() != "Bearer upstream-secret" {
		t.Fatalf("%d, the server saw %v", code, lastAuth.Load())
	}
	// Refusals are recorded after their answers, so the journal's last
	// decision may be one of theirs.
	sent := slices.DeleteFunc(e.decisions(), func(d record.Decision) bool { return !d.Forwarded })
	if len(sent) != 2 {
		t.Fatalf("want the two calls that reached the server: %+v", sent)
	}
	if d := sent[1]; d.Effect != "deny" || d.Enforced || d.Actor.Agent != "report-bot" {
		t.Fatalf("%+v", d)
	}
	if strings.Contains(e.cmd("", "export", "--config", e.config)+e.log.String(), "upstream-secret") {
		t.Fatal("the credential is in the journal or the log")
	}
}
