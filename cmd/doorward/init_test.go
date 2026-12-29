package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

//nolint:gosec // made-up credentials, to see that none is copied
const clientFile = `{"note":"kept","mcpServers":{
 "Git Lab":{"type":"http","url":"https://gitlab/mcp?v=1","headers":{"Authorization":"Bearer ${GITLAB_TOKEN}","X-Team":"a"},"timeout":5},
 "ci":{"url":"http://ci/mcp","headers":{"authorization":"token SECRET-IN-FILE"}},
 "vs":{"type":"http","url":"https://vs/mcp","headers":{"Authorization":"${env:VS_TOKEN}"}},
 "asks":{"type":"http","url":"https://asks/mcp","headers":{"Authorization":"Bearer ${input:pat}"}},
 "login":{"type":"http","url":"https://login/mcp","oauth":{"clientId":"x"}},
 "files":{"command":"npx","args":["files"]},
 "old":{"type":"sse","url":"https://old/sse"},
 "var":{"type":"http","url":"https://h/mcp?key=${KEY}"},
 "pass":{"type":"http","url":"https://u:p@h/mcp"},
 "doorward":{"type":"http","url":"https://h/mcp"}}}`

func TestImportClients(t *testing.T) {
	im, err := importClients([]byte(clientFile), "https://gw/")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(im.servers)
	want := `[{"name":"git-lab","upstream":"https://gitlab/mcp?v=1","credential_env":"GITLAB_TOKEN","credential_prefix":"Bearer "},` +
		`{"name":"asks","upstream":"https://asks/mcp","credential_env":"DOORWARD_ASKS_CREDENTIAL","credential_prefix":"Bearer "},` +
		`{"name":"ci","upstream":"http://ci/mcp","credential_env":"DOORWARD_CI_CREDENTIAL","credential_prefix":"token "},` +
		`{"name":"login","upstream":"https://login/mcp","credential_env":"DOORWARD_LOGIN_CREDENTIAL","credential_prefix":"Bearer "},` +
		`{"name":"vs","upstream":"https://vs/mcp","credential_env":"VS_TOKEN"}]`
	if string(got) != want {
		t.Errorf("servers\n%s\nwant\n%s", got, want)
	}
	var client struct {
		Note    string                    `json:"note"`
		Servers map[string]map[string]any `json:"mcpServers"`
	}
	if err := json.Unmarshal(im.client, &client); err != nil || client.Note != "kept" || len(client.Servers) != 10 {
		t.Fatalf("%v %s", err, im.client)
	}
	//nolint:gosec // as above
	for label, url := range map[string]string{"Git Lab": "https://gw/mcp/git-lab", "ci": "https://gw/mcp/ci", "login": "https://gw/mcp/login",
		"old": "https://old/sse", "var": "https://h/mcp?key=${KEY}", "pass": "https://u:p@h/mcp", "doorward": "https://h/mcp"} {
		if client.Servers[label]["url"] != url {
			t.Errorf("%s: %v", label, client.Servers[label])
		}
	}
	if g := client.Servers["Git Lab"]; g["timeout"] != 5.0 || fmt.Sprint(g["headers"]) != "map[X-Team:a]" {
		t.Errorf("%v", g)
	}
	all := string(got) + string(im.client) + strings.Join(im.notes, "\n")
	for _, gone := range []string{"SECRET-IN-FILE", "GITLAB_TOKEN}", "clientId"} {
		if strings.Contains(all, gone) {
			t.Errorf("%q is still there", gone)
		}
	}
	notes := strings.Join(im.notes, "\n")
	for _, label := range []string{"Git Lab: agents go on sending the header X-Team", "ci: its credential is not in a plain variable", "asks: its credential",
		"login: oauth removed", "login: no Authorization header", "files: left as it is", "old: left as it is", "var: left as it is", "pass: left as it is", "doorward: left as it is"} {
		if !strings.Contains(notes, label) {
			t.Errorf("no note %q in\n%s", label, notes)
		}
	}
}

func TestImportRefuses(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":        `{// a comment`,
		"no servers":      `{"mcpServers":{}}`,
		"another file":    `{"name":"x"}`,
		"nothing to take": `{"servers":{"fs":{"command":"npx"}}}`,
		"one name twice":  `{"servers":{"a b":{"url":"http://x"},"a-b":{"url":"http://y"}}}`,
	} {
		if im, err := importClients([]byte(body), "https://gw"); err == nil {
			t.Errorf("%s: %+v", name, im)
		}
	}
}

func TestInitWritesAWorkingSetupOnce(t *testing.T) {
	var issuer string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, issuer, issuer+"/keys")
	}))
	defer idp.Close()
	issuer = idp.URL
	from, dir := filepath.Join(t.TempDir(), "mcp.json"), filepath.Join(t.TempDir(), "new")
	if err := os.WriteFile(from, []byte(clientFile), 0o600); err != nil {
		t.Fatal(err)
	}
	f := initFlags{from: from, issuer: issuer, publicURL: "https://gw", kid: "anna", dir: dir}
	bad := f
	bad.kid = "../anna"
	if err := initialize(context.Background(), bad, io.Discard); err == nil {
		t.Fatal("a key id that is a path")
	}
	bad = f
	bad.issuer += "/other"
	if err := initialize(context.Background(), bad, io.Discard); err == nil {
		t.Fatal("another issuer")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("a failed init left files")
	}
	var out strings.Builder
	if err := initialize(context.Background(), f, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "https://gw/mcp/git-lab") {
		t.Error(out.String())
	}
	cfg, err := loadConfig(filepath.Join(dir, "doorward.json"))
	if err != nil || len(cfg.Servers) != 5 || cfg.Identity.JWKSURL != issuer+"/keys" || cfg.trust()[0].KID != "anna" {
		t.Fatalf("%v %+v", err, cfg)
	}
	for _, name := range []string{"doorward.json", "clients.json", "doorward.env", "anna.jwk"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, info, err)
		}
	}
	key, _ := os.ReadFile(filepath.Join(dir, "anna.jwk"))
	if err := initialize(context.Background(), f, io.Discard); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(filepath.Join(dir, "anna.jwk")); string(again) != string(key) {
		t.Fatal("the signing key was replaced")
	}
}
