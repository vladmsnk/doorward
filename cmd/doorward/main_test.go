package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vladmsnk/doorward/internal/app/rules"
	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

func TestDispatchRefuses(t *testing.T) {
	out, err := runCmd()
	if !errors.Is(err, errUsage) || out != usage {
		t.Errorf("no command: %v %q", err, out)
	}
	out, err = runCmd("frobnicate")
	if !errors.Is(err, errUsage) || out != usage {
		t.Errorf("unknown command: %v %q", err, out)
	}
	missing := filepath.Join(t.TempDir(), "none.json")
	for _, cmd := range []string{"serve", "check", "adapt", "export"} {
		if _, err := runCmd(cmd, "--config", missing); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s without a configuration: %v", cmd, err)
		}
	}
}

func TestDispatchVersion(t *testing.T) {
	if out, err := runCmd("version"); err != nil || out != version+"\n" {
		t.Fatalf("%v %q", err, out)
	}
}

func TestDispatchInit(t *testing.T) {
	var issuer string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "jwks_uri": issuer + "/keys"})
	}))
	defer idp.Close()
	issuer = idp.URL
	from, dir := filepath.Join(t.TempDir(), "mcp.json"), t.TempDir()
	if err := os.WriteFile(from, []byte(`{"mcpServers":{"ci":{"type":"http","url":"http://ci/mcp"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runCmd("init", "--from", from, "--issuer", issuer, "--public-url", "https://gw.example", "--kid", "anna", "--dir", dir)
	if err != nil || !strings.Contains(out, "https://gw.example/mcp/ci") {
		t.Fatalf("%v %s", err, out)
	}
	for _, name := range []string{"doorward.json", "anna.jwk"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	}
}

func TestDispatchStoresListsAndShowsAProposal(t *testing.T) {
	e := start(t)
	draft, err := runCmd("patch", "withdraw", "--config", e.config, "--agent", "bot")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := dispatch(context.Background(), []string{"patch", "propose", "--config", e.config}, strings.NewReader(draft), &out, quiet); err != nil {
		t.Fatal(err)
	}
	var res rules.Result
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res.Digest == "" {
		t.Fatalf("%v %s", err, out.String())
	}
	list := e.cmd("", "patch", "list", "--config", e.config)
	if want := res.Digest + " " + res.Status + " cli "; !strings.Contains(list, want) {
		t.Errorf("list lacks %q: %s", want, list)
	}
	canon, err := canonical.Transform([]byte(draft))
	if err != nil {
		t.Fatal(err)
	}
	if shown := e.cmd("", "patch", "show", "--config", e.config, res.Digest); shown != string(canon)+"\n" {
		t.Errorf("shown %q, proposed %q", shown, canon)
	}
}

func TestKeygenKeepsAnExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "anna.jwk")
	if err := keygen("anna", path, io.Discard); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := keygen("anna", path, io.Discard); err == nil {
		t.Fatal("a signing key was written over")
	}
	if now, err := os.ReadFile(path); err != nil || !bytes.Equal(first, now) {
		t.Fatalf("the key changed: %v", err)
	}
}
