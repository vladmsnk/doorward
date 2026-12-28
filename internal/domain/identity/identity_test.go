package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

type signer struct {
	alg, kid string
	key      crypto.Signer
}

func keys(t *testing.T) ([]signer, KeySet) {
	t.Helper()
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, ok, _ := ed25519.GenerateKey(rand.Reader)
	signers := []signer{{"RS256", "r1", rk}, {"PS256", "p1", rk}, {"ES256", "e1", ek}, {"EdDSA", "o1", ok}}
	var jwks []map[string]string
	for _, s := range signers {
		j, err := PublicJWK(s.kid, s.alg, s.key.Public())
		if err != nil {
			t.Fatal(err)
		}
		jwks = append(jwks, j)
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // a weak key, to show that ParseJWKS leaves it out
	sj, _ := PublicJWK("small", "RS256", small.Public())
	enc, _ := PublicJWK("enc", "RS256", rk.Public())
	enc["use"] = "enc"
	raw, _ := json.Marshal(map[string]any{"keys": append(jwks, sj, enc)})
	ks, err := ParseJWKS(raw)
	if err != nil {
		t.Fatal(err)
	}
	return signers, ks
}

var pol = Policy{Issuer: "https://idp.example", Audience: "https://doorward.example/mcp/ci", Leeway: time.Minute}

func claims() map[string]any {
	return map[string]any{
		"iss": pol.Issuer, "aud": pol.Audience, "sub": "anna@example.com", "client_id": "deploy-bot",
		"exp": now.Add(time.Hour).Unix(), "iat": now.Unix(),
	}
}

func TestEveryAlgorithmVerifies(t *testing.T) {
	signers, ks := keys(t)
	if _, ok := ks["small"]; ok {
		t.Fatal("1024-bit RSA key accepted")
	}
	if _, ok := ks["enc"]; ok {
		t.Fatal("encryption key accepted")
	}
	for _, s := range signers {
		tok, err := Sign(claims(), s.alg, s.kid, s.key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := Verify(tok, ks, pol, now)
		if err != nil {
			t.Fatalf("%s: %v", s.alg, err)
		}
		if a := (Names{}).Actor(c, GradeVerified, "claude-code"); a.Agent != "deploy-bot" || a.Principal != "anna@example.com" {
			t.Fatalf("%+v", a)
		}
	}
}

func TestVerifyRefuses(t *testing.T) {
	signers, ks := keys(t)
	rs := signers[0]
	with := func(edit func(map[string]any)) string {
		c := claims()
		edit(c)
		tok, _ := Sign(c, rs.alg, rs.kid, rs.key)
		return tok
	}
	good := with(func(map[string]any) {})
	parts := strings.Split(good, ".")
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"r1"}`)) + "." + parts[1] + "."
	hs := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"r1"}`)) + "." + parts[1] + "." + parts[2]
	nokid := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + parts[1] + "." + parts[2]
	confused := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"r1"}`)) + "." + parts[1] + "." + parts[2]
	crit := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"r1","crit":["exp"]}`)) + "." + parts[1] + "." + parts[2]
	dup := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"r1","kid":"e1"}`)) + "." + parts[1] + "." + parts[2]
	cases := map[string]struct {
		tok  string
		want error
	}{
		"garbage":            {"not.a.jwt.at.all", ErrForm},
		"two parts":          {"a.b", ErrForm},
		"duplicate header":   {dup, ErrForm},
		"crit extension":     {crit, ErrForm},
		"alg none":           {none, ErrAlg},
		"alg HS256":          {hs, ErrAlg},
		"no kid":             {nokid, ErrKid},
		"unknown kid":        {strings.Replace(good, parts[0], base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"zz"}`)), 1), ErrKid},
		"algorithm confused": {confused, ErrKeyType},
		"changed payload":    {parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"x"}`)) + "." + parts[2], ErrSignature},
		"wrong issuer":       {with(func(c map[string]any) { c["iss"] = "https://evil.example" }), ErrIssuer},
		"wrong audience":     {with(func(c map[string]any) { c["aud"] = []string{"https://other.example"} }), ErrAudience},
		"no audience":        {with(func(c map[string]any) { delete(c, "aud") }), ErrAudience},
		"expired":            {with(func(c map[string]any) { c["exp"] = now.Add(-2 * time.Minute).Unix() }), ErrExpired},
		"no expiry":          {with(func(c map[string]any) { delete(c, "exp") }), ErrExpired},
		"not before":         {with(func(c map[string]any) { c["nbf"] = now.Add(5 * time.Minute).Unix() }), ErrNotYet},
		"issued later":       {with(func(c map[string]any) { c["iat"] = now.Add(5 * time.Minute).Unix() }), ErrNotYet},
	}
	for name, c := range cases {
		if _, err := Verify(c.tok, ks, pol, now); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v want %v", name, err, c.want)
		}
	}
	if _, err := Verify(with(func(c map[string]any) { c["exp"] = now.Add(-30 * time.Second).Unix() }), ks, pol, now); err != nil {
		t.Errorf("within leeway: %v", err)
	}
}

func TestAgentClaimIsTheOnlyOne(t *testing.T) {
	signers, ks := keys(t)
	rs := signers[0]
	const act = "deploy-bot" // act.sub of claims()
	for _, x := range []struct {
		name  string
		by    AgentClaim
		set   map[string]any
		agent string // empty: refused
	}{
		{"claim missing, others present", "cid", map[string]any{"client_id": "app", "azp": "app", "appid": "app"}, ""},
		{"claim empty", "azp", map[string]any{"azp": "", "client_id": "app"}, ""},
		{"claim not a string", "appid", map[string]any{"appid": []string{"app"}}, ""},
		{"claim no one may configure", "email", map[string]any{"email": "app"}, ""},
		{"Entra v2.0, act.sub ignored", "azp", map[string]any{"azp": "guid", "client_id": "other"}, "guid"},
		{"Entra v1.0", "appid", map[string]any{"appid": "guid", "azp": "other"}, "guid"},
		{"Okta", "cid", map[string]any{"cid": "0oa1", "client_id": "other"}, "0oa1"},
		{"client_id", "client_id", map[string]any{"client_id": "app", "azp": "other"}, "app"},
		{"workload", "sub", map[string]any{"sub": "system:serviceaccount:ci:bot"}, "system:serviceaccount:ci:bot"},
		{"unset", "", map[string]any{"cid": "0oa1", "appid": "guid"}, act},
	} {
		c := claims()
		maps.Copy(c, x.set)
		tok, err := Sign(c, rs.alg, rs.kid, rs.key)
		if err != nil {
			t.Fatal(err)
		}
		p := pol
		p.AgentClaim = x.by
		got, err := Verify(tok, ks, p, now)
		if x.agent == "" {
			unverified, _ := ReadUnverified(tok)
			if a := (Names{Agent: x.by}).Actor(unverified, GradeAsserted, ""); !errors.Is(err, ErrAgent) || a.Agent != "" {
				t.Errorf("%s: %v, agent %q", x.name, err, a.Agent)
			}
			continue
		}
		if a := (Names{Agent: x.by}).Actor(got, GradeVerified, ""); err != nil || a.Agent != x.agent {
			t.Errorf("%s: %v, agent %q", x.name, err, a.Agent)
		}
	}
}

func TestActorOrder(t *testing.T) {
	cases := []struct {
		c     Claims
		agent string
		princ string
	}{
		{Claims{Sub: "anna", ActSub: "deploy-bot", ClientID: "app", Azp: "z"}, "deploy-bot", "anna"},
		{Claims{Sub: "anna", ClientID: "app", Azp: "z"}, "app", "anna"},
		{Claims{Sub: "anna", Azp: "z"}, "z", "anna"},
		{Claims{Sub: "svc", ClientID: "svc"}, "svc", ""},
		{Claims{Sub: "anna"}, "", "anna"},
	}
	for _, c := range cases {
		if a := (Names{}).Actor(c.c, GradeAsserted, ""); a.Agent != c.agent || a.Principal != c.princ {
			t.Errorf("%+v: %+v", c.c, a)
		}
	}
	tok, _ := Sign(map[string]any{"sub": "anna", "act": map[string]any{"sub": "deploy-bot"}}, "EdDSA", "k", ed25519.NewKeyFromSeed(make([]byte, 32)))
	if c, ok := ReadUnverified(tok); !ok || (Names{}).Actor(c, GradeAsserted, "").Agent != "deploy-bot" {
		t.Fatalf("act claim: %+v", c)
	}
	if _, ok := ReadUnverified("garbage"); ok {
		t.Fatal("garbage read")
	}
	if FromHeader("Basic abc") != "" || FromHeader("bearer xyz") != "xyz" {
		t.Fatal("FromHeader")
	}
}

func TestPerson(t *testing.T) {
	for _, x := range []struct {
		name string
		by   PersonClaim
		c    Claims
		want string
	}{
		{"sub", "", Claims{Azp: "bot", Sub: "1f"}, "1f"},
		{"sub is the agent", "", Claims{Azp: "bot", Sub: "bot"}, ""},
		{"by name", "preferred_username", Claims{Azp: "bot", Sub: "1f", Username: "anna"}, "anna"},
		{"a person without the claim is still a person", "preferred_username", Claims{Azp: "bot", Sub: "1f"}, "1f"},
		{"the agent's own service account", "preferred_username", Claims{Azp: "Bot", Sub: "1f", Username: "service-account-bot"}, ""},
		{"another agent's service account", "preferred_username", Claims{Azp: "bot", Sub: "1f", Username: "service-account-other"}, "service-account-other"},
		{"upn", "upn", Claims{Azp: "bot", Sub: "1f", UPN: "anna@example.com", Username: "x"}, "anna@example.com"},
	} {
		if a := (Names{Person: x.by}).Actor(x.c, GradeVerified, ""); a.Principal != x.want {
			t.Errorf("%s: %q", x.name, a.Principal)
		}
	}
	if PersonClaim("email").Known() {
		t.Error("an address nobody checked names a person")
	}
}
