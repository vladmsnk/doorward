// Command demo-idp is a toy identity provider for the demo: OAuth client
// credentials (RFC 6749 4.4) with the resource parameter (RFC 8707),
// RS256 tokens, a JWKS, and Shared Signals events when an account is
// disabled. Not part of the product; use your own identity provider in
// any real setup.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/identity"
)

func main() {
	listen := flag.String("listen", ":9000", "listen address")
	issuer := flag.String("issuer", "http://demo-idp:9000", "issuer URL")
	clients := flag.String("clients", "deploy-bot:demo,report-bot:demo,support-bot:demo,guardian:demo,nightly-bot:demo,doorward:demo,admin:demo", "client_id:secret,…")
	flag.Parse()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	secrets := map[string]string{}
	for _, c := range strings.Split(*clients, ",") {
		id, secret, _ := strings.Cut(c, ":")
		secrets[id] = secret
	}
	authenticated := func(r *http.Request) (string, bool) {
		id, secret, ok := r.BasicAuth()
		if !ok {
			id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
		}
		want, known := secrets[id]
		return id, known && subtle.ConstantTimeCompare([]byte(secret), []byte(want)) == 1
	}
	sign := func(typ string, claims map[string]any) (string, error) {
		return identity.SignTyped(typ, claims, "RS256", "demo-1", key)
	}
	events := newTransmitter(*issuer, sign)
	mux := http.NewServeMux()
	events.routes(mux)
	mux.HandleFunc("POST /demo/disable", func(w http.ResponseWriter, r *http.Request) {
		if id, ok := authenticated(r); !ok || id != "admin" {
			http.Error(w, "only admin may disable an account", http.StatusUnauthorized)
			return
		}
		if err := events.disable(r.PostFormValue("account")); err != nil {
			http.Error(w, "sign", 500)
		}
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		jwk, _ := identity.PublicJWK("demo-1", "RS256", key.Public())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
	})
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": *issuer, "token_endpoint": *issuer + "/token", "jwks_uri": *issuer + "/jwks",
			"grant_types_supported": []string{"client_credentials"}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		id, ok := authenticated(r)
		if !ok || events.isDisabled(id) || r.PostFormValue("grant_type") != "client_credentials" {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		life := 300
		if s := r.PostFormValue("demo_lifetime"); s != "" {
			life, _ = strconv.Atoi(s)
		}
		sub := r.PostFormValue("demo_user")
		if sub == "" {
			sub = id
		}
		now := time.Now()
		tok, err := sign("JWT", map[string]any{"iss": *issuer, "aud": r.PostFormValue("resource"), "sub": sub, "client_id": id,
			"iat": now.Unix(), "exp": now.Add(time.Duration(life) * time.Second).Unix()})
		if err != nil {
			http.Error(w, "sign", 500)
			return
		}
		if id == "doorward" {
			events.loggedIn(tok)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": life})
	})
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
