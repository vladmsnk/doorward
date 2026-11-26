package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

// fakeJenkins answers like an MCP server with three Jenkins tools.
func fakeJenkins(t *testing.T) *httptest.Server {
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
		w.Header().Set("Content-Type", "application/json")
		switch m.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-1")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"jenkins","version":"1"}}}`, m.ID)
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
	dir    string
	config string
	front  string
	ui     string
	cancel context.CancelFunc
	done   chan error
}

func start(t *testing.T) *e2e {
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
	t.Setenv("E2E_DATABASE_URL", dsn+sep+"search_path="+schema)
	t.Setenv("E2E_JENKINS_TOKEN", "upstream-secret")

	dir := t.TempDir()
	var keyLine bytes.Buffer
	if err := dispatch(ctx, []string{"keygen", "--kid", "anna", "--out", filepath.Join(dir, "anna.jwk")}, nil, &keyLine, slog.Default()); err != nil {
		t.Fatal(err)
	}
	jenkins := fakeJenkins(t)
	cfg := fmt.Sprintf(`{"listen":"127.0.0.1:0","ui_listen":"127.0.0.1:0","public_url":"http://doorward.test","database_url_env":"E2E_DATABASE_URL",
	 "servers":[{"name":"jenkins","upstream":%q,"credential_env":"E2E_JENKINS_TOKEN","credential_prefix":"Bearer "}],
	 "keys":[%s]}`, jenkins.URL+"/mcp", strings.TrimSpace(keyLine.String()))
	path := filepath.Join(dir, "doorward.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	conf, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	e := &e2e{t: t, dir: dir, config: path, cancel: cancel, done: make(chan error, 1)}
	ready := make(chan string, 1)
	go func() {
		e.done <- serve(runCtx, conf, slog.New(slog.NewTextHandler(io.Discard, nil)), func(a map[string]string) { ready <- a["gateway"] + " " + a["ui"] })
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
	req, _ := http.NewRequest("POST", e.front+"/mcp/jenkins", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	claims, _ := json.Marshal(map[string]string{"sub": "anna@example.com", "client_id": agent})
	req.Header.Set("Authorization", "Bearer eyJhbGciOiJub25lIn0."+b64(claims)+".AA")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (e *e2e) cmd(stdin string, args ...string) string {
	e.t.Helper()
	var out bytes.Buffer
	if err := dispatch(context.Background(), args, strings.NewReader(stdin), &out, slog.Default()); err != nil {
		e.t.Fatalf("%v: %v", args, err)
	}
	return out.String()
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
	status, body := e.call("deploy-bot", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`)
	if status != 200 || !strings.Contains(body, "done") {
		t.Fatalf("observe mode must forward: %d %s", status, body)
	}
	d := e.decisions()
	last := d[len(d)-1]
	if last.Effect != "deny" || last.Reason != "not_allowed" || !last.Forwarded || last.Tier != "unconfirmed" || last.Actor.Agent != "deploy-bot" {
		t.Fatalf("%+v", last)
	}

	settings := e.cmd("", "catalog", "draft", "--config", e.config, "--server", "jenkins", "--profile", "../../profiles/jenkins.json")
	if !strings.Contains(settings, `"object_arg": "jobFullName"`) || strings.Contains(settings, "brandNewTool") {
		t.Fatalf("catalog draft: %s", settings)
	}
	if res := e.signSubmit(settings); !strings.Contains(res, `"accepted"`) {
		t.Fatalf("settings: %s", res)
	}
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`)
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"replayBuild","arguments":{"jobFullName":"run-tests","mainScript":"x"}}}`)
	baseline := e.cmd("", "baseline", "draft", "--config", e.config, "--server", "jenkins")
	if !strings.Contains(baseline, `"run-tests"`) || strings.Contains(baseline, "replayBuild") {
		t.Fatalf("baseline draft must grant run-tests and leave replayBuild out: %s", baseline)
	}
	widen := fmt.Sprintf(`{"type":"doorward.patch.v1","class":"widen","issued":%q,"rules":[
	 {"agent":"deploy-bot","server":"jenkins","ops":["triggerBuild"],"objects":["run-tests"],"effect":"allow"}]}`, time.Now().UTC().Format(time.RFC3339))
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

	enforce := fmt.Sprintf(`{"type":"doorward.patch.v1","class":"settings","issued":%q,"modes":[{"server":"jenkins","mode":"enforce"}]}`, time.Now().UTC().Format(time.RFC3339))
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

// setupJenkins confirms the catalog from the profile and grants
// deploy-bot its usual work, as a person would before turning the
// guardian on.
func (e *e2e) setupJenkins() {
	e.t.Helper()
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	settings := e.cmd("", "catalog", "draft", "--config", e.config, "--server", "jenkins", "--profile", "../../profiles/jenkins.json")
	if res := e.signSubmit(settings); !strings.Contains(res, `"accepted"`) {
		e.t.Fatalf("settings: %s", res)
	}
	grant := fmt.Sprintf(`{"type":"doorward.patch.v1","class":"widen","issued":%q,"rules":[
	 {"agent":"deploy-bot","server":"jenkins","ops":["triggerBuild"],"objects":["run-tests"],"effect":"allow"},
	 {"agent":"deploy-bot","server":"jenkins","ops":["getJobs"],"effect":"allow"},
	 {"agent":"guardian","server":"doorward","ops":["journal_recent","rules_active","propose_patch"],"effect":"allow"}]}`, time.Now().UTC().Format(time.RFC3339))
	if res := e.signSubmit(grant); !strings.Contains(res, `"accepted"`) {
		e.t.Fatalf("grant: %s", res)
	}
}

func TestGuardianProposesThroughTheGateway(t *testing.T) {
	e := start(t)
	e.setupJenkins()
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"getJobs","arguments":{}}}`)
	for i := 0; i < 40; i++ {
		e.call("deploy-bot", fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`, 100+i))
	}
	claims, _ := json.Marshal(map[string]string{"sub": "guardian", "client_id": "guardian"})
	t.Setenv("E2E_GUARDIAN_TOKEN", "eyJhbGciOiJub25lIn0."+b64(claims)+".AA")
	out := e.cmd("", "guardian", "--gateway", e.front, "--token-env", "E2E_GUARDIAN_TOKEN", "--once")
	if !strings.Contains(out, "burst deploy-bot jenkins triggerBuild: pending") {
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
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":500,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`)
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":501,"method":"tools/call","params":{"name":"getJobs","arguments":{}}}`)
	d := e.decisions()
	build, jobs := d[len(d)-2], d[len(d)-1]
	if build.Effect != "deny" || build.Reason != "denied_by_rule" || jobs.Effect != "allow" {
		t.Fatalf("after the guardian's patch: %+v\n%+v", build, jobs)
	}
}
