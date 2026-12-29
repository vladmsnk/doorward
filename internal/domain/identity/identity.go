// Package identity reads and verifies the bearer token of a call and
// names its actor (spec/identity.md). Pure: keys and time are arguments.
package identity

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

const (
	GradeUnknown  = "unknown"
	GradeAsserted = "asserted"
	GradeVerified = "verified"
)

var (
	ErrForm      = errors.New("identity: not a JWT")
	ErrAlg       = errors.New("identity: algorithm not accepted")
	ErrKid       = errors.New("identity: unknown key id")
	ErrKeyType   = errors.New("identity: key does not match algorithm")
	ErrSignature = errors.New("identity: bad signature")
	ErrIssuer    = errors.New("identity: wrong issuer")
	ErrAudience  = errors.New("identity: wrong audience")
	ErrExpired   = errors.New("identity: expired or no expiry")
	ErrNotYet    = errors.New("identity: not valid yet")
	ErrAgent     = errors.New("identity: no agent in the configured claim")
)

type Claims struct {
	Iss, Sub, ClientID, Azp, ActSub string
	// Appid is Entra ID's client in v1.0 tokens, Cid is Okta's.
	Appid, Cid string
	// Sid is the provider's session (OpenID Connect).
	Sid string
	// Username is preferred_username (OpenID Connect), UPN is Entra ID's.
	Username, UPN string
	Aud           []string
	Exp, Nbf, Iat *float64
}

// AgentClaim is the claim that names the agent. The zero value takes the
// first there is of act.sub, client_id and azp.
type AgentClaim string

// PersonClaim is the claim that names the person an agent acts for. The
// zero value is sub.
type PersonClaim string

func (by PersonClaim) Known() bool {
	return by == "" || by == "sub" || by == "preferred_username" || by == "upn"
}

// Person names whom the agent acts for, "" when it acts on its own. A
// token without the configured claim keeps its sub: taking its person for
// nobody would give it the rights of an agent on its own.
func (by PersonClaim) Person(c Claims, agent string) string {
	name := ""
	switch by {
	case "preferred_username":
		name = c.Username
		if name == "service-account-"+strings.ToLower(agent) {
			return ""
		}
	case "upn":
		name = c.UPN
	}
	if name = cmp.Or(name, c.Sub); name == agent {
		return ""
	}
	return name
}

// Known reports whether the claim may be configured.
func (by AgentClaim) Known() bool {
	switch by {
	case "client_id", "azp", "appid", "cid", "sub":
		return true
	}
	return false
}

func (by AgentClaim) agent(c Claims) string {
	switch by {
	case "":
		return cmp.Or(c.ActSub, c.ClientID, c.Azp)
	case "client_id":
		return c.ClientID
	case "azp":
		return c.Azp
	case "appid":
		return c.Appid
	case "cid":
		return c.Cid
	case "sub":
		return c.Sub
	}
	return ""
}

// Names says which claims name the agent and the person.
type Names struct {
	Agent  AgentClaim
	Person PersonClaim
}

// Actor names the agent and principal of claims.
func (n Names) Actor(c Claims, grade, client string) record.Actor {
	agent := n.Agent.agent(c)
	return record.Actor{Agent: agent, Principal: n.Person.Person(c, agent), Client: client, Grade: grade}
}

// FromHeader returns the token of an Authorization header, if it is a
// bearer token.
func FromHeader(h string) string {
	scheme, tok, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(tok)
}

type parsed struct {
	alg, kid     string
	typ          string
	payload      *canonical.Value
	claims       Claims
	signingInput []byte
	sig          []byte
}

func parse(token string) (parsed, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return parsed{}, ErrForm
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	pb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return parsed{}, ErrForm
	}
	h, err := canonical.Parse(hb)
	if err != nil || !h.IsObject() || h.Get("crit") != nil {
		return parsed{}, ErrForm
	}
	p, err := canonical.Parse(pb)
	if err != nil || !p.IsObject() {
		return parsed{}, ErrForm
	}
	return parsed{
		alg:          str(h.Get("alg")),
		kid:          str(h.Get("kid")),
		typ:          strings.TrimPrefix(strings.ToLower(str(h.Get("typ"))), "application/"),
		payload:      p,
		claims:       claimsOf(p),
		signingInput: []byte(parts[0] + "." + parts[1]),
		sig:          sig,
	}, nil
}

func str(v *canonical.Value) string {
	if v == nil || !v.IsString() {
		return ""
	}
	return v.Str()
}

func num(v *canonical.Value) *float64 {
	if v == nil || v.Kind() != canonical.Number {
		return nil
	}
	n := v.Num()
	return &n
}

func claimsOf(p *canonical.Value) Claims {
	c := Claims{
		Iss: str(p.Get("iss")), Sub: str(p.Get("sub")),
		ClientID: str(p.Get("client_id")), Azp: str(p.Get("azp")),
		Appid: str(p.Get("appid")), Cid: str(p.Get("cid")),
		ActSub: str(p.Get("act").Get("sub")), Sid: str(p.Get("sid")),
		Username: str(p.Get("preferred_username")), UPN: str(p.Get("upn")),
		Exp: num(p.Get("exp")), Nbf: num(p.Get("nbf")), Iat: num(p.Get("iat")),
	}
	switch aud := p.Get("aud"); {
	case aud == nil:
	case aud.IsString():
		c.Aud = []string{aud.Str()}
	case aud.Kind() == canonical.Array:
		for _, a := range aud.Items() {
			if a.IsString() {
				c.Aud = append(c.Aud, a.Str())
			}
		}
	}
	return c
}

// ReadUnverified returns a token's claims without checking anything.
func ReadUnverified(token string) (Claims, bool) {
	p, err := parse(token)
	return p.claims, err == nil
}

type Policy struct {
	Issuer   string
	Audience string
	Leeway   time.Duration
	// AgentClaim, when set, must be in the token: a fallback would let a
	// token choose which claim names the agent.
	AgentClaim AgentClaim
}

// Verify checks a token against keys, policy and time (RFC 7519, RFC 7515).
func Verify(token string, keys KeySet, pol Policy, now time.Time) (Claims, error) {
	p, err := parse(token)
	if err != nil {
		return Claims{}, err
	}
	if e := p.payload.Get("events"); p.typ == eventType || (e != nil && e.IsObject()) {
		return Claims{}, ErrEventToken
	}
	if err := checkSignature(p, keys); err != nil {
		return Claims{}, err
	}
	c := p.claims
	if c.Iss != pol.Issuer {
		return Claims{}, ErrIssuer
	}
	if !contains(c.Aud, pol.Audience) {
		return Claims{}, ErrAudience
	}
	t := float64(now.Unix())
	lee := pol.Leeway.Seconds()
	if c.Exp == nil || *c.Exp <= t-lee {
		return Claims{}, ErrExpired
	}
	if (c.Nbf != nil && *c.Nbf > t+lee) || (c.Iat != nil && *c.Iat > t+lee) {
		return Claims{}, ErrNotYet
	}
	if pol.AgentClaim != "" && pol.AgentClaim.agent(c) == "" {
		return Claims{}, ErrAgent
	}
	return c, nil
}

func checkSignature(p parsed, keys KeySet) error {
	if !accepted[p.alg] {
		return ErrAlg
	}
	k, ok := keys[p.kid]
	if p.kid == "" || !ok {
		return ErrKid
	}
	return verifySig(p, k)
}

var accepted = map[string]bool{"RS256": true, "PS256": true, "ES256": true, "EdDSA": true}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func verifySig(p parsed, k Key) error {
	if k.Alg != "" && k.Alg != p.alg {
		return ErrKeyType
	}
	sum := sha256.Sum256(p.signingInput)
	switch pub := k.Public.(type) {
	case *rsa.PublicKey:
		var err error
		switch p.alg {
		case "RS256":
			err = rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], p.sig)
		case "PS256":
			err = rsa.VerifyPSS(pub, crypto.SHA256, sum[:], p.sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		default:
			return ErrKeyType
		}
		if err != nil {
			return ErrSignature
		}
	case *ecdsa.PublicKey:
		if p.alg != "ES256" {
			return ErrKeyType
		}
		if len(p.sig) != 64 {
			return ErrSignature
		}
		r, s := new(big.Int).SetBytes(p.sig[:32]), new(big.Int).SetBytes(p.sig[32:])
		if !ecdsa.Verify(pub, sum[:], r, s) {
			return ErrSignature
		}
	case ed25519.PublicKey:
		if p.alg != "EdDSA" {
			return ErrKeyType
		}
		if !ed25519.Verify(pub, p.signingInput, p.sig) {
			return ErrSignature
		}
	default:
		return ErrKeyType
	}
	return nil
}
