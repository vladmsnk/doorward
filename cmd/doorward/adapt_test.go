package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/patch"
)

func wikiServer(t *testing.T) string {
	t.Helper()
	const tools = `{"tools":[
		{"name":"get_page","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"id":{"type":"string"}}}},
		{"name":"delete_page","inputSchema":{"type":"object","properties":{"id":{"type":"string"}}}}]}`
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&m)
		result := json.RawMessage(`{}`)
		if m.Method == "tools/list" {
			result = json.RawMessage(tools)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result})
	}))
	t.Cleanup(s.Close)
	return s.URL
}

// draftingModel answers each step of a draft by what its system prompt
// asks for. The rules leave page p1 open against the policy, so that the
// review has a disagreement to show.
func draftingModel(t *testing.T) string {
	t.Helper()
	answers := map[string]string{
		"Now survey the server": `{"scheme":"page","agents":["bot"]}`,
		"Describe every tool":   `{"operations":[{"op":"get_page","tier":"read","object_args":["id"]},{"op":"delete_page","tier":"critical","object_args":["id"]}]}`,
		"Now write the rules": `{"rules":[{"agent":"bot","ops":["get_page","delete_page"],"objects":["*"],"effect":"allow"},
			{"agent":"bot","ops":["delete_page"],"objects":["p9"],"effect":"deny"}],"open":["who deletes?"]}`,
		"You test an access gateway": `{"cases":[{"agent":"bot","person":"anna","tool":"get_page","args":{"id":"p2"},"expect":"allow","why":"open"},
			{"agent":"bot","person":"anna","tool":"get_page","args":{"id":"p1"},"expect":"deny","why":"closed"}]}`,
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var ask struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &ask)
		for marker, answer := range answers {
			if len(ask.Messages) > 0 && strings.Contains(ask.Messages[0].Content, marker) {
				_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": answer}}}})
				return
			}
		}
		t.Errorf("unexpected question: %s", body)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func adaptConfig(t *testing.T, model string) string {
	t.Helper()
	adapt := ""
	if model != "" {
		adapt = `,"adapt":{"url":"` + model + `","model":"m"}`
	}
	return writeConfig(t, `{"public_url":"https://gw.example","servers":[{"name":"wiki","upstream":"`+wikiServer(t)+`"}]`+adapt+`}`)
}

func TestAdaptRefuses(t *testing.T) {
	dir := t.TempDir()
	policyFile, broken := filepath.Join(dir, "policy.md"), filepath.Join(dir, "broken.json")
	for path, body := range map[string]string{policyFile: "bot reads pages", broken: "{"} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	with, without := adaptConfig(t, "http://127.0.0.1:1"), adaptConfig(t, "")
	missing := filepath.Join(dir, "none")
	_, brokenErr := catalog.ParseProfile([]byte("{"))
	for _, c := range []struct {
		name, config, want string
		args               []string
	}{
		{"no model", without, "adapt: the configuration names no model", []string{"--server", "crm"}},
		{"unknown server", with, `server "crm" is not configured`, []string{"--server", "crm"}},
		{"the gateway's own server", with, `server "doorward" is not configured`, []string{"--server", "doorward"}},
		{"no policy", with, "adapt needs --policy", []string{"--server", "wiki"}},
		{"policy missing", with, "open " + missing, []string{"--server", "wiki", "--policy", missing}},
		{"profile missing", with, "open " + missing, []string{"--server", "wiki", "--policy", policyFile, "--profile", missing}},
		{"profile broken", with, brokenErr.Error(), []string{"--server", "wiki", "--policy", policyFile, "--profile", broken}},
	} {
		out := filepath.Join(t.TempDir(), "out")
		_, err := runCmd(append([]string{"adapt", "--config", c.config, "--dir", out}, c.args...)...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("%s: wrote %s", c.name, out)
		}
	}
}

func TestAdaptWritesAProfilePatchesAndAReview(t *testing.T) {
	dir := t.TempDir()
	policyFile, out := filepath.Join(dir, "policy.md"), filepath.Join(dir, "out")
	if err := os.WriteFile(policyFile, []byte("bot reads pages but never p1"), 0o600); err != nil {
		t.Fatal(err)
	}
	said, err := runCmd("adapt", "--config", adaptConfig(t, draftingModel(t)), "--server", "wiki", "--policy", policyFile, "--dir", out)
	if err != nil {
		t.Fatal(err, said)
	}
	if !strings.Contains(said, "objects are named: page") || !strings.Contains(said, "Wrote "+out) {
		t.Error(said)
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	profile, err := catalog.ParseProfile(read("profile.json"))
	if err != nil || len(profile.Operations) != 2 {
		t.Fatal(err, profile)
	}
	for name, want := range map[string]struct {
		class          string
		catalog, rules int
	}{"catalog.json": {patch.Settings, 2, 0}, "rules.json": {patch.Widen, 0, 1}, "deny.json": {patch.Narrow, 0, 1}} {
		var p patch.Patch
		if err := json.Unmarshal(read(name), &p); err != nil {
			t.Fatal(name, err)
		}
		if p.Class != want.class || len(p.Catalog) != want.catalog || len(p.Rules) != want.rules {
			t.Errorf("%s: %+v", name, p)
		}
	}
	review := string(read("review.md"))
	for _, want := range []string{"# Before you sign", "1 example calls, written from the policy alone, are decided as it says; 1 are not.",
		"## Rules and policy may disagree", "## Critical operations opened\n\n- bot may use delete_page on *", "## Questions the policy leaves open\n\n- who deletes?"} {
		if !strings.Contains(review, want) {
			t.Errorf("review lacks %q:\n%s", want, review)
		}
	}
}
