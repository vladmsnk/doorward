package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// strictServer lists its tools on two pages, and only to who sends want.
func strictServer(t *testing.T, want string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if want != "" && r.Header.Get("Authorization") != want {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		var m struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params map[string]string `json:"params"`
		}
		if _ = json.NewDecoder(r.Body).Decode(&m); m.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		result := `{"protocolVersion":"2025-11-25","capabilities":{}}`
		if m.Method == "tools/list" {
			result = `{"tools":[{"name":"one"}],"nextCursor":"2"}`
			if m.Params["cursor"] == "2" {
				result = `{"tools":[{"name":"two"}]}`
			}
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, m.ID, result)
	}))
	t.Cleanup(srv.Close)
	return srv
}

const signer = `"keys":[{"kid":"anna","role":"human","classes":["widen"],"public_key":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]`

func runCheck(t *testing.T, cfg, token string) (string, error) {
	t.Helper()
	c, err := loadConfig(writeConfig(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = check(context.Background(), c, "", token, &out)
	return out.String(), err
}

func TestCheckFindsWhatIsWrong(t *testing.T) {
	t.Setenv("CHECK_TOKEN", "right")
	t.Setenv("CHECK_WRONG", "wrong")
	idp := newIDP(t)
	strict, open := strictServer(t, "Bearer right"), strictServer(t, "")
	id := `"identity":` + idp.config() + ","
	server := func(url, more string) string {
		return fmt.Sprintf(`"servers":[{"name":"ci","upstream":%q%s}],`, url, more)
	}
	aud := "http://doorward.test/mcp/ci"
	const cred = `,"credential_env":"CHECK_TOKEN","credential_prefix":"Bearer "` //nolint:gosec // names of settings, no secrets
	good := id + server(strict.URL, cred) + signer
	entra := `"identity":` + strings.TrimSuffix(idp.config(), "}") + `,"agent_claim":"azp"},` + server(strict.URL, cred+`,"audience":"6e74"`) + signer
	for _, x := range []struct{ name, cfg, token, want string }{
		{"no database", good, "", "FAIL  database: CHECK_NO_DATABASE is not set"},
		{"no identity", server(strict.URL, cred) + signer, "", "warn  identity: not configured"},
		{"keys unreachable", `"identity":{"issuer":"https://idp","jwks_url":"http://127.0.0.1:1/k"},` + signer, "", "FAIL  identity: cannot read the keys"},
		{"nobody can sign", id + `"keys":[]`, "", "FAIL  keys: no person's key"},
		{"credential not set", id + server(strict.URL, `,"credential_env":"CHECK_UNSET"`) + signer, "", "FAIL  server ci: neither CHECK_UNSET nor CHECK_UNSET_FILE is set"},
		{"wrong credential", id + server(strict.URL, `,"credential_env":"CHECK_WRONG","credential_prefix":"Bearer "`) + signer, "", "HTTP 401 from " + strict.URL + "; check the credential"},
		{"server unreachable", id + server("http://127.0.0.1:1/mcp", cred) + signer, "", "FAIL  server ci: "},
		{"both pages of tools", good, "", "ok    server ci: 2 tools"},
		{"open to anyone", id + server(open.URL, cred) + signer, "", "warn  server ci: it lists its tools without a credential too"},
		{"token for another server", good, idp.token("bot", "account", time.Hour), `its aud is "account", and must contain "` + aud + `"`},
		{"expired token", good, idp.token("bot", aud, -time.Hour), "refused: it expired at "},
		{"token of another provider", good, newIDP(t).token("bot", aud, time.Hour), "refused: "},
		{"the server's own token", good, "glpat-123", "it is not a JWT"},
		{"token without an agent", good, idp.tokenOf(aud, time.Hour, map[string]any{"client_id": nil}), "it names no agent"},
		{"address where the audience is a GUID", entra, idp.tokenOf(aud, time.Hour, map[string]any{"azp": "bot"}), `must contain "6e74"`},
		{"agent in another claim", entra, idp.token("bot", "6e74", time.Hour), `it has no claim "azp"`},
		{"token as Entra ID issues it", entra, idp.tokenOf("6e74", time.Hour, map[string]any{"azp": "bot"}), `ok    token for ci: agent "bot"`},
		{"good token", good, idp.token("bot", aud, time.Hour), `ok    token for ci: agent "bot"`},
	} {
		out, err := runCheck(t, `{"public_url":"http://doorward.test","database_url_env":"CHECK_NO_DATABASE",`+x.cfg+`}`, x.token)
		if err == nil || !strings.Contains(out, x.want) {
			t.Errorf("%s: %v\n%s", x.name, err, out)
		}
		if x.token != "" && strings.Contains(out, x.token) || strings.Contains(out, "Bearer") {
			t.Errorf("%s: a credential is printed\n%s", x.name, out)
		}
	}
}

func TestCheckChangesNothing(t *testing.T) {
	dsn := os.Getenv("DOORWARD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("DOORWARD_TEST_POSTGRES_DSN not set")
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	t.Setenv("CHECK_DATABASE", dsn+sep+"search_path=nothing_here")
	idp := newIDP(t)
	cfg := `{"public_url":"http://doorward.test","database_url_env":"CHECK_DATABASE","identity":` + idp.config() + `,` + signer + `}`
	for range 2 {
		out, err := runCheck(t, cfg, "")
		if err != nil || !strings.Contains(out, "serve will create the tables") {
			t.Fatalf("%v\n%s", err, out)
		}
	}
}

func TestRefusedTokensAreExplainedOnceAMinute(t *testing.T) {
	idp := newIDP(t)
	e := startWith(t, idp)
	bad := idp.token("bot", "account", time.Hour)
	for range 3 {
		if code, _ := e.raw("Bearer "+bad, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); code != 401 {
			t.Fatal(code)
		}
	}
	log := e.log.String()
	if strings.Count(log, "token refused") != 1 || !strings.Contains(log, `must contain`) || !strings.Contains(log, "http://doorward.test/mcp/ci") {
		t.Fatal(log)
	}
	if strings.Contains(log, bad) {
		t.Fatal("the token is in the log")
	}
	at := time.Unix(0, 0)
	x := &explaining{log: slog.Default(), now: func() time.Time { return at }, said: map[string]time.Time{}}
	if !x.due("ci a") || x.due("ci a") || !x.due("ci b") {
		t.Fatal("once for each reason")
	}
	if at = at.Add(time.Minute); !x.due("ci a") {
		t.Fatal("again after a minute")
	}
}

func TestCheckOfOneServer(t *testing.T) {
	srv := strictServer(t, "")
	path := writeConfig(t, fmt.Sprintf(`{"public_url":"http://doorward.test","database_url_env":"CHECK_NO_DATABASE",%s,
		"servers":[{"name":"ci","upstream":%q},{"name":"wiki","upstream":%q}]}`, signer, srv.URL, srv.URL))
	for _, name := range []string{"crm", "doorward"} {
		out, err := runCmd("check", "--config", path, "--server", name)
		if err == nil || err.Error() != `server "`+name+`" is not in the configuration` || out != "" {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
	// The database is not there, so the check fails after it reported.
	out, err := runCmd("check", "--config", path, "--server", "wiki")
	if err == nil || !strings.Contains(out, "ok    server wiki: 2 tools") || strings.Contains(out, "server ci") {
		t.Errorf("%v\n%s", err, out)
	}
}
