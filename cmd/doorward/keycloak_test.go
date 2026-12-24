package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/identity"
)

// keycloak is a realm of a real Keycloak, made for one test. Start one:
//
//	docker run --rm -p 127.0.0.1:18080:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
//	  -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin keycloak/keycloak:26.8.4 start-dev \
//	  --features=ssf --hostname=http://127.0.0.1:18080
//
// and set DOORWARD_TEST_KEYCLOAK=http://127.0.0.1:18080.
type keycloak struct {
	t     *testing.T
	base  string
	realm string
	admin string
}

func newKeycloak(t *testing.T, realm string) *keycloak {
	base := os.Getenv("DOORWARD_TEST_KEYCLOAK")
	if base == "" {
		t.Skip("DOORWARD_TEST_KEYCLOAK not set")
	}
	k := &keycloak{t: t, base: base, realm: realm}
	var got struct {
		Token string `json:"access_token"`
	}
	k.form("/realms/master/protocol/openid-connect/token", url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"admin"}, "password": {"admin"}}, &got)
	k.admin = got.Token
	k.ask("DELETE", "/admin/realms/"+realm, nil, nil)
	if code := k.ask("POST", "/admin/realms", map[string]any{
		"realm": realm, "enabled": true, "attributes": map[string]string{"ssf.transmitterEnabled": "true"},
		"users": []any{map[string]any{"username": "anna", "enabled": true, "email": "anna@example.com", "emailVerified": true, "firstName": "A", "lastName": "B",
			"credentials": []any{map[string]any{"type": "password", "value": "pw"}}}},
		"clients": []any{
			map[string]any{"clientId": "deploy-bot", "publicClient": true, "directAccessGrantsEnabled": true, "protocolMappers": []any{
				audience("the tool server", "included.custom.audience", ciAudience),
				// Keycloak calls a token inactive when the client that asks is not in its audience.
				audience("doorward asks about it", "included.client.audience", "doorward")}},
			map[string]any{"clientId": "doorward", "secret": providerSecret, "serviceAccountsEnabled": true,
				"attributes": map[string]string{"ssf.enabled": "true", "ssf.defaultSubjects": "ALL"}},
		},
	}, nil); code != 201 {
		t.Fatalf("creating the realm: %d", code)
	}
	t.Cleanup(func() { k.ask("DELETE", "/admin/realms/"+realm, nil, nil) })
	var scopes, clients []struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		ClientID string `json:"clientId"`
	}
	k.ask("GET", k.path("/client-scopes"), nil, &scopes)
	k.ask("GET", k.path("/clients?clientId=doorward"), nil, &clients)
	for _, s := range scopes {
		if strings.HasPrefix(s.Name, "ssf.") {
			k.ask("PUT", k.path("/clients/"+clients[0].ID+"/optional-client-scopes/"+s.ID), nil, nil)
		}
	}
	return k
}

func audience(name, kind, value string) map[string]any {
	return map[string]any{"name": name, "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper", "config": map[string]string{kind: value, "access.token.claim": "true"}}
}

func (k *keycloak) path(p string) string { return "/admin/realms/" + k.realm + p }
func (k *keycloak) issuer() string       { return k.base + "/realms/" + k.realm }
func (k *keycloak) openid(p string) string {
	return "/realms/" + k.realm + "/protocol/openid-connect/" + p
}

func (k *keycloak) do(req *http.Request, into any) int {
	k.t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		k.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if into != nil {
		if err := json.Unmarshal(body, into); err != nil {
			k.t.Fatalf("%s: %d %s", req.URL, resp.StatusCode, body)
		}
	}
	return resp.StatusCode
}

func (k *keycloak) ask(method, path string, body, into any) int {
	k.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, k.base+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+k.admin)
	return k.do(req, into)
}

func (k *keycloak) form(path string, form url.Values, into any) {
	k.t.Helper()
	req, _ := http.NewRequest("POST", k.base+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if code := k.do(req, into); code/100 != 2 {
		k.t.Fatalf("%s: %d", path, code)
	}
}

type login struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
}

func (k *keycloak) login() (l login, c identity.Claims) {
	k.t.Helper()
	k.form(k.openid("token"), url.Values{"grant_type": {"password"}, "client_id": {"deploy-bot"}, "username": {"anna"}, "password": {"pw"}, "scope": {"openid"}}, &l)
	c, _ = identity.ReadUnverified(l.Access)
	if c.Sid == "" {
		k.t.Fatalf("no session in the token: %+v", c)
	}
	return l, c
}

func (k *keycloak) enable(id string, on bool) {
	k.ask("PUT", k.path("/users/"+id), map[string]any{"enabled": on}, nil)
}

func (k *keycloak) logout(l login) {
	k.form(k.openid("logout"), url.Values{"client_id": {"deploy-bot"}, "refresh_token": {l.Refresh}}, nil)
}

func (k *keycloak) logoutAll(_ login, c identity.Claims) {
	k.ask("POST", k.path("/users/"+c.Sub+"/logout"), nil, nil)
}
func (k *keycloak) disable(_ login, c identity.Claims) { k.enable(c.Sub, false) }
func (k *keycloak) remove(_ login, c identity.Claims) {
	k.ask("DELETE", k.path("/users/"+c.Sub), nil, nil)
}

type kcCase struct {
	name string
	// again enables anna first: her tokens issued from then on count.
	again    bool
	withdraw func(login, identity.Claims)
}

// mustStopAll starts a call, withdraws the access behind it, and wants
// the call stopped within 5 s and new ones refused.
func (k *keycloak) mustStopAll(provider, cause string, cases []kcCase) {
	ci := newStepCI(k.t, time.Second)
	who := `"client_id":"doorward","client_secret_env":"E2E_PROVIDER_SECRET"`
	idp := &testIDP{written: fmt.Sprintf(`{"issuer":%q,"jwks_url":%q,`, k.issuer(), k.base+k.openid("certs")) + strings.ReplaceAll(provider, "WHO", who) + "}",
		issue: func() string { l, _ := k.login(); return l.Access }}
	e := startOn(k.t, idp, ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	_, first := k.login()
	anna := first.Sub
	for i, x := range cases {
		if x.again {
			time.Sleep(time.Second)
			k.enable(anna, true)
		}
		l, claims := k.login()
		c := e.long(l.Access)
		at := time.Now()
		x.withdraw(l, claims)
		end := <-ci.ended
		if d := end.at.Sub(at); end.finished || d > 5*time.Second {
			k.t.Fatalf("%s: finished %v, after %v\n%s", x.name, end.finished, d, e.log.String())
		} else {
			k.t.Logf("%s: stopped after %v", x.name, d.Round(time.Millisecond))
		}
		if text := c.wait(k.t); !strings.Contains(text, "stopped (revoked), record ") {
			k.t.Errorf("%s: %q", x.name, text)
		}
		if code, _ := e.raw("Bearer "+l.Access, nextBuild); code != 401 {
			k.t.Errorf("%s: a new call: %d", x.name, code)
		}
		if s := e.stops(); len(s) != i+1 || s[i].Cause != cause {
			k.t.Errorf("%s: %+v", x.name, s)
		}
	}
	e.checkJournal()
}

func TestKeycloakEvents(t *testing.T) {
	k := newKeycloak(t, "events")
	k.mustStopAll(fmt.Sprintf(`"events":{"metadata_url":%q,"token_url":%q,WHO}`, k.issuer()+"/.well-known/ssf-configuration", k.base+k.openid("token")), "event", []kcCase{
		{"the person logs out", false, func(l login, _ identity.Claims) { k.logout(l) }},
		{"an administrator ends every session of the person", false, k.logoutAll},
		{"an administrator disables the person", false, k.disable},
		{"an administrator deletes the person", true, k.remove},
	})
}

// TestKeycloakTokenChecks includes what Keycloak sends no event for.
func TestKeycloakTokenChecks(t *testing.T) {
	k := newKeycloak(t, "checks")
	k.mustStopAll(fmt.Sprintf(`"introspection":{"url":%q,WHO}`, k.base+k.openid("token/introspect")), "token", []kcCase{
		{"the person logs out", false, func(l login, _ identity.Claims) { k.logout(l) }},
		{"an administrator ends the session (no event)", false, func(_ login, c identity.Claims) { k.ask("DELETE", k.path("/sessions/"+c.Sid), nil, nil) }},
		{"the token is revoked (no event)", false, func(l login, _ identity.Claims) {
			k.form(k.openid("revoke"), url.Values{"client_id": {"deploy-bot"}, "token": {l.Access}, "token_type_hint": {"access_token"}}, nil)
		}},
		{"an administrator ends every session of the person", false, k.logoutAll},
		{"an administrator disables the person", false, k.disable},
		{"an administrator deletes the person", true, k.remove},
	})
}
