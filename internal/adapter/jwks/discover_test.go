package jwks

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiscover(t *testing.T) {
	var at, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != at {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	issuer := srv.URL + "/realms/work"
	good := fmt.Sprintf(`{"issuer":%q,"jwks_uri":"https://idp/keys"}`, issuer)
	const oidc, oauth = "/realms/work/.well-known/openid-configuration", "/.well-known/oauth-authorization-server/realms/work"
	for _, x := range []struct{ name, issuer, at, body, want string }{
		{"OpenID Connect", issuer, oidc, good, ""},
		{"RFC 8414", issuer, oauth, good, ""},
		{"another issuer", issuer, oidc, `{"issuer":"https://evil","jwks_uri":"https://evil/keys"}`, `names the issuer "https://evil"`},
		{"a slash more", issuer + "/", oidc, good, "names the issuer"},
		{"no metadata", issuer, "/elsewhere", good, "status 404"},
		{"not JSON", issuer, oidc, `<html>`, "invalid character"},
		{"no keys", issuer, oidc, fmt.Sprintf(`{"issuer":%q}`, issuer), "no usable jwks_uri"},
		{"keys in a file", issuer, oidc, fmt.Sprintf(`{"issuer":%q,"jwks_uri":"file:///etc/passwd"}`, issuer), "status 404"},
		{"not a URL", "work", oidc, good, "is not an http"},
		{"a query", issuer + "?a=b", oidc, good, "is not an http"},
	} {
		at, body = x.at, x.body
		got, err := Discover(context.Background(), x.issuer, srv.Client())
		if x.want == "" && (err != nil || got != "https://idp/keys") {
			t.Errorf("%s: %q %v", x.name, got, err)
		}
		if x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want)) {
			t.Errorf("%s: %q %v", x.name, got, err)
		}
	}
}

func TestDiscoverKeepsKeysOnHTTPS(t *testing.T) {
	var issuer string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":"http://idp/keys"}`, issuer)
	}))
	defer srv.Close()
	issuer = srv.URL
	if got, err := Discover(context.Background(), issuer, srv.Client()); err == nil {
		t.Fatalf("keys in clear for an https issuer: %q", got)
	}
}
