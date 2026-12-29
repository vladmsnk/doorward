package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"time"

	"github.com/vladmsnk/doorward/internal/adapter/decision"
	"github.com/vladmsnk/doorward/internal/adapter/httpgw"
	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Config is doorward.json. Unknown members are refused, so a misspelt
// setting is an error, not a silent default.
type Config struct {
	Listen         string          `json:"listen,omitempty"`
	UIListen       string          `json:"ui_listen,omitempty"`
	PublicURL      string          `json:"public_url,omitempty"`
	DatabaseURLEnv string          `json:"database_url_env,omitempty"`
	Identity       *IdentityConfig `json:"identity,omitempty"`
	Servers        []ServerConfig  `json:"servers,omitempty"`
	Keys           []KeyConfig     `json:"keys,omitempty"`
	ProposalTTL    string          `json:"proposal_ttl,omitempty"`
	Guardian       *GuardianConfig `json:"guardian,omitempty"`
	Checker        *CheckerConfig  `json:"checker,omitempty"`
	Adapt          *AdaptConfig    `json:"adapt,omitempty"`
}

// AdaptConfig names the model that drafts profiles and rules for a new
// server, see spec/adapt.md.
type AdaptConfig struct {
	URL             string `json:"url,omitempty"`
	Model           string `json:"model,omitempty"`
	KeyEnv          string `json:"key_env,omitempty"`
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
}

// CheckerConfig has a decision model look at calls the rules allow, see
// spec/checker.md. The model's provider sees the arguments of the calls.
type CheckerConfig struct {
	// URL is the whole address of a decision API, not of a chat API.
	URL    string `json:"url,omitempty"`
	Model  string `json:"model,omitempty"`
	KeyEnv string `json:"key_env,omitempty"`
	// PassAt is the probability of "pass" from which a call goes through;
	// unset, decision.DefaultPassAt.
	PassAt *float64 `json:"pass_at,omitempty"`
	// Tiers are the tiers it looks at; unset, write and critical.
	Tiers []string `json:"tiers,omitempty"`
	// Purposes says of each agent what it is for.
	Purposes map[string]string `json:"purposes,omitempty"`
	// Fallback is asked each time the model answers 429.
	Fallback *FallbackConfig `json:"fallback,omitempty"`
	// OnFailure is "deny" (default) or "pass" when no answer comes.
	OnFailure string `json:"on_failure,omitempty"`
	Timeout   string `json:"timeout,omitempty"`
	// Answers shows the model what the agent read before, so the provider
	// sees excerpts of tool answers too.
	Answers bool `json:"answers,omitempty"`
}

// FallbackConfig names a second decision model, with the bar that belongs
// to it. Its provider sees what the first one's does.
type FallbackConfig struct {
	URL    string   `json:"url,omitempty"`
	Model  string   `json:"model,omitempty"`
	KeyEnv string   `json:"key_env,omitempty"`
	PassAt *float64 `json:"pass_at,omitempty"`
}

func (c *FallbackConfig) check() error {
	if !isHTTP(c.URL) || c.Model == "" {
		return errors.New("checker.fallback: an http or https url and a model are required")
	}
	if u, err := url.Parse(c.URL); err != nil || !decision.IsEndpoint(u.Path) {
		return errors.New("checker.fallback.url: the whole address of a decision API, ending in /decisions or /systemone")
	}
	if c.PassAt == nil || !(*c.PassAt > 0 && *c.PassAt <= 1) {
		return errors.New("checker.fallback.pass_at: required, above 0, at most 1; the first model's bar does not fit another model")
	}
	return nil
}

func (c *CheckerConfig) check() error {
	if !isHTTP(c.URL) || c.Model == "" {
		return errors.New("checker: an http or https url and a model are required")
	}
	if u, err := url.Parse(c.URL); err != nil || !decision.IsEndpoint(u.Path) {
		return errors.New("checker.url: the whole address of a decision API, ending in /decisions or /systemone; a chat model no longer works here")
	}
	if c.PassAt != nil && !(*c.PassAt > 0 && *c.PassAt <= 1) {
		return errors.New("checker.pass_at: above 0, at most 1")
	}
	if c.OnFailure != "" && c.OnFailure != policy.ReviewFailurePass && c.OnFailure != policy.ReviewFailureClose {
		return errors.New("checker.on_failure: deny or pass")
	}
	if c.Fallback != nil {
		if err := c.Fallback.check(); err != nil {
			return err
		}
	}
	for _, t := range c.Tiers {
		if !catalog.ValidTier(t) {
			return fmt.Errorf("checker.tiers: %q is not one of read, write, critical", t)
		}
	}
	if d, err := time.ParseDuration(cmp.Or(c.Timeout, defaultCheckTimeout)); err != nil || d <= 0 || d > time.Minute {
		return errors.New("checker.timeout: a duration of at most 1m")
	}
	return nil
}

const defaultCheckTimeout = "10s"

// review builds what the gateway asks. The key is read from the
// environment, never from the file.
func (c *CheckerConfig) review() (gateway.Review, error) {
	timeout, _ := time.ParseDuration(cmp.Or(c.Timeout, defaultCheckTimeout))
	tiers := c.Tiers
	if len(tiers) == 0 {
		tiers = []string{catalog.Write, catalog.Critical}
	}
	key := ""
	if c.KeyEnv != "" {
		var err error
		if key, err = secretFor("checker", c.KeyEnv); err != nil {
			return gateway.Review{}, err
		}
	}
	passAt := decision.DefaultPassAt
	if c.PassAt != nil {
		passAt = *c.PassAt
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, MaxIdleConnsPerHost: 32}}
	reviewer := decision.New(c.URL, c.Model, key, passAt, client)
	if f := c.Fallback; f != nil {
		secondKey := ""
		if f.KeyEnv != "" {
			var err error
			if secondKey, err = secretFor("checker.fallback", f.KeyEnv); err != nil {
				return gateway.Review{}, err
			}
		}
		reviewer.WithSecond(f.URL, f.Model, secondKey, *f.PassAt)
	}
	return gateway.Review{Reviewer: reviewer, Model: c.Model, Tiers: tiers, Purposes: c.Purposes,
		OnFailure: cmp.Or(c.OnFailure, policy.ReviewFailureClose), Timeout: timeout, Answers: c.Answers}, nil
}

type IdentityConfig struct {
	Issuer  string `json:"issuer,omitempty"`
	JWKSURL string `json:"jwks_url,omitempty"`
	// AgentClaim names the agent in place of act.sub, client_id and azp.
	AgentClaim identity.AgentClaim `json:"agent_claim,omitempty"`
	// PersonClaim names the person in place of sub.
	PersonClaim identity.PersonClaim `json:"person_claim,omitempty"`
	// SharedAudience allows servers the same audience: a token for one is
	// then good at the others.
	SharedAudience bool                 `json:"shared_audience,omitempty"`
	Introspection  *IntrospectionConfig `json:"introspection,omitempty"`
	Events         *EventsConfig        `json:"events,omitempty"`
}

// IntrospectionConfig turns token checks on: the provider is asked
// whether each token is still active (RFC 7662).
type IntrospectionConfig struct {
	URL             string `json:"url,omitempty"`
	ClientID        string `json:"client_id,omitempty"`
	ClientSecretEnv string `json:"client_secret_env,omitempty"`
}

// EventsConfig turns security events on: the provider is polled for
// ended sessions and accounts (Shared Signals).
type EventsConfig struct {
	MetadataURL     string `json:"metadata_url,omitempty"`
	TokenURL        string `json:"token_url,omitempty"`
	ClientID        string `json:"client_id,omitempty"`
	ClientSecretEnv string `json:"client_secret_env,omitempty"`
}

func (c *IdentityConfig) check() error {
	if c.Issuer == "" || c.JWKSURL == "" {
		return errors.New("identity: issuer and jwks_url are both required")
	}
	if !c.PersonClaim.Known() {
		return fmt.Errorf("identity.person_claim: %q is not one of sub, preferred_username, upn", c.PersonClaim)
	}
	if c.AgentClaim != "" && !c.AgentClaim.Known() {
		return fmt.Errorf("identity.agent_claim: %q is not one of client_id, azp, appid, cid, sub", c.AgentClaim)
	}
	if i := c.Introspection; i != nil && (!isHTTP(i.URL) || i.ClientID == "" || i.ClientSecretEnv == "") {
		return errors.New("identity.introspection: an http or https url, client_id and client_secret_env are required")
	}
	if e := c.Events; e != nil && (!isHTTP(e.MetadataURL) || !isHTTP(e.TokenURL) || e.ClientID == "" || e.ClientSecretEnv == "") {
		return errors.New("identity.events: an http or https metadata_url and token_url, client_id and client_secret_env are required")
	}
	return nil
}

func isHTTP(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

type ServerConfig struct {
	Name             string `json:"name,omitempty"`
	Upstream         string `json:"upstream,omitempty"`
	CredentialEnv    string `json:"credential_env,omitempty"`
	CredentialPrefix string `json:"credential_prefix,omitempty"`
	// Audience is what tokens for this server have in aud. Unset, it is
	// the server's resource URL.
	Audience *string `json:"audience,omitempty"`
	// Scopes are what a client asks the identity provider for to get a
	// token for this server.
	Scopes []string `json:"scopes,omitempty"`
	// ObserveWithCredential gives every verified agent all the credential
	// can do until the server enforces (I-10a).
	ObserveWithCredential bool `json:"observe_with_credential,omitempty"`
}

type KeyConfig struct {
	KID       string   `json:"kid,omitempty"`
	Role      string   `json:"role,omitempty"`
	Classes   []string `json:"classes,omitempty"`
	PublicKey string   `json:"public_key,omitempty"`
	MaxTTL    string   `json:"max_ttl,omitempty"`
	// RetiredAfter is the last journal seq at which the key's patches
	// count: earlier patches still verify, later ones are refused.
	RetiredAfter int64 `json:"retired_after,omitempty"`
}

// GuardianConfig names the agent the guardian acts as; see spec/guardian.md.
type GuardianConfig struct {
	Agent string `json:"agent,omitempty"`
}

// ToolServer is the reserved name of doorward's own tool server.
const ToolServer = "doorward"

var serverName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// scopeToken is RFC 6749 section 3.3, which is also safe in a quoted
// header parameter.
var scopeToken = regexp.MustCompile(`^[!#-\[\]-~]+$`)

func loadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) check() error {
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if c.UIListen == "" {
		c.UIListen = "127.0.0.1:8081"
	}
	if c.DatabaseURLEnv == "" {
		c.DatabaseURLEnv = "DOORWARD_DATABASE_URL"
	}
	if c.ProposalTTL == "" {
		c.ProposalTTL = "1h"
	}
	if _, err := time.ParseDuration(c.ProposalTTL); err != nil {
		return fmt.Errorf("proposal_ttl: %w", err)
	}
	if !isHTTP(c.PublicURL) {
		return errors.New("public_url: an http or https URL is required")
	}
	if c.Adapt != nil && (!isHTTP(c.Adapt.URL) || c.Adapt.Model == "") {
		return errors.New("adapt: an http or https url and a model are required")
	}
	if c.Checker != nil {
		if err := c.Checker.check(); err != nil {
			return err
		}
	}
	if c.Identity != nil {
		if err := c.Identity.check(); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for _, s := range c.Servers {
		if !serverName.MatchString(s.Name) || s.Name == ToolServer || seen[s.Name] {
			return fmt.Errorf("server %q: a unique lower-case name other than %q is required", s.Name, ToolServer)
		}
		seen[s.Name] = true
		if !isHTTP(s.Upstream) {
			return fmt.Errorf("server %s: upstream must be an http or https URL", s.Name)
		}
		for _, scope := range s.Scopes {
			if !scopeToken.MatchString(scope) {
				return fmt.Errorf("server %s: %q is not an OAuth scope", s.Name, scope)
			}
		}
		if s.ObserveWithCredential && (c.Identity == nil || s.CredentialEnv == "") {
			return fmt.Errorf("server %s: observe_with_credential needs identity and credential_env, or anyone could use the credential", s.Name)
		}
	}
	if err := c.checkAudiences(); err != nil {
		return err
	}
	if _, err := patch.KeysOf(c.trust()); err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	for _, k := range c.Keys {
		if k.MaxTTL != "" {
			if _, err := time.ParseDuration(k.MaxTTL); err != nil {
				return fmt.Errorf("key %s: max_ttl: %w", k.KID, err)
			}
		}
	}
	return nil
}

func (c *Config) server(name string) (ServerConfig, bool) {
	for _, s := range c.Servers {
		if s.Name == name {
			return s, true
		}
	}
	return ServerConfig{}, false
}

// audience is what a token for a server must have in aud.
func (c *Config) audience(server string) string {
	if s, ok := c.server(server); ok && s.Audience != nil {
		return *s.Audience
	}
	return httpgw.Resource(c.PublicURL, server)
}

func (c *Config) checkAudiences() error {
	of := map[string]string{}
	for _, name := range c.serverNames() {
		aud := c.audience(name)
		if aud == "" {
			return fmt.Errorf("server %s: audience is empty", name)
		}
		if other, ok := of[aud]; ok && (c.Identity == nil || !c.Identity.SharedAudience) {
			return fmt.Errorf("servers %s and %s have the audience %q: a token for one would open the other (identity.shared_audience allows it)", other, name, aud)
		}
		of[aud] = name
	}
	return nil
}

func (c *Config) trust() []record.TrustKey {
	var out []record.TrustKey
	for _, k := range c.Keys {
		classes := k.Classes
		if classes == nil {
			classes = []string{}
		}
		ttl, _ := time.ParseDuration(k.MaxTTL)
		if k.Role == patch.RoleGuardian && ttl == 0 {
			ttl = time.Hour
		}
		out = append(out, record.TrustKey{KID: k.KID, Role: k.Role, Classes: classes, PublicKey: k.PublicKey,
			MaxTTLS: int64(ttl.Seconds()), RetiredAfter: k.RetiredAfter})
	}
	return out
}

func (c *Config) serverNames() []string {
	names := []string{ToolServer}
	for _, s := range c.Servers {
		names = append(names, s.Name)
	}
	return names
}

func (c *Config) proposalTTL() time.Duration {
	d, _ := time.ParseDuration(c.ProposalTTL)
	return d
}

func (c *IdentityConfig) names() identity.Names {
	return identity.Names{Agent: c.AgentClaim, Person: c.PersonClaim}
}
