package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/vladmsnk/doorward/internal/adapter/httpgw"
	"github.com/vladmsnk/doorward/internal/adapter/jwks"
)

type initFlags struct{ from, issuer, publicURL, kid, dir string }

// initialize writes a configuration, a signing key and a client file for
// the servers in an MCP client file. It overwrites nothing.
func initialize(ctx context.Context, f initFlags, out io.Writer) error {
	if f.from == "" || f.issuer == "" || f.publicURL == "" || f.kid == "" {
		return errors.New("init needs --from, --issuer, --public-url and --kid")
	}
	if f.kid != filepath.Base(f.kid) {
		return fmt.Errorf("--kid %q is also the key's file name: no path", f.kid)
	}
	raw, err := os.ReadFile(f.from)
	if err != nil {
		return err
	}
	im, err := importClients(raw, f.publicURL)
	if err != nil {
		return fmt.Errorf("%s: %w", f.from, err)
	}
	keysURL, err := jwks.Discover(ctx, f.issuer, &http.Client{Timeout: checkTimeout})
	if err != nil {
		return fmt.Errorf("find the identity provider's keys: %w", err)
	}
	at := func(name string) string { return filepath.Join(f.dir, name) }
	configAt, clientAt, keyAt, envAt := at("doorward.json"), at("clients.json"), at(f.kid+".jwk"), at("doorward.env")
	for _, p := range []string{configAt, clientAt, keyAt, envAt} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s exists: nothing was written", p)
		}
	}
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return err
	}
	var trusted bytes.Buffer
	if err := keygen(f.kid, keyAt, &trusted); err != nil {
		return err
	}
	cfg := Config{PublicURL: f.publicURL, Identity: &IdentityConfig{Issuer: f.issuer, JWKSURL: keysURL}, Servers: im.servers, Keys: make([]KeyConfig, 1)}
	if err := json.Unmarshal(trusted.Bytes(), &cfg.Keys[0]); err != nil {
		return err
	}
	body, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	env := "DOORWARD_DATABASE_URL=\n"
	for _, s := range im.servers {
		if line := s.CredentialEnv + "=\n"; !strings.Contains("\n"+env, "\n"+line) {
			env += line
		}
	}
	for _, w := range []struct {
		path string
		body []byte
	}{{configAt, append(body, '\n')}, {clientAt, append(im.client, '\n')}, {envAt, []byte(env)}} {
		if err := os.WriteFile(w.path, w.body, 0o600); err != nil {
			return err
		}
	}
	if _, err := loadConfig(configAt); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s  doorward's configuration, %d servers\n%s  its secrets, to fill in\n%s  for the agents, in place of %s\n%s  your signing key: keep it on your machine, not on the server\n\n",
		configAt, len(im.servers), envAt, clientAt, f.from, keyAt)
	for _, n := range im.notes {
		fmt.Fprintln(out, "note  "+n)
	}
	fmt.Fprintln(out, "\nThe identity provider must put these audiences in the agents' tokens:")
	for _, s := range im.servers {
		fmt.Fprintln(out, "  "+httpgw.Resource(f.publicURL, s.Name))
	}
	fmt.Fprintf(out, "\nNext: fill in %s, then doorward check --config %s --token-file AGENT_TOKEN\n", envAt, configAt)
	return nil
}
