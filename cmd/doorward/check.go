package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/adapter/jwks"
	"github.com/vladmsnk/doorward/internal/adapter/mcpclient"
	"github.com/vladmsnk/doorward/internal/adapter/pg"
	"github.com/vladmsnk/doorward/internal/domain/identity"
)

var errCheck = errors.New("the setup is not ready")

const checkTimeout = 10 * time.Second

// checker tries what serve and the first agent will need. It changes
// nothing: no table, no record.
type checker struct {
	cfg    *Config
	client *http.Client
	out    io.Writer
	failed bool
}

func (c *checker) ok(what, detail string)   { fmt.Fprintf(c.out, "ok    %s: %s\n", what, detail) }
func (c *checker) warn(what, detail string) { fmt.Fprintf(c.out, "warn  %s: %s\n", what, detail) }
func (c *checker) fail(what, detail string) {
	c.failed = true
	fmt.Fprintf(c.out, "FAIL  %s: %s\n", what, detail)
}

// check reports on every part, so that one run shows all that is wrong.
// With a token it also says which agent each server would take it for.
func check(ctx context.Context, cfg *Config, server, token string, out io.Writer) error {
	c := &checker{cfg: cfg, out: out, client: &http.Client{Timeout: checkTimeout}}
	servers := cfg.Servers
	if server != "" {
		servers = nil
		for _, s := range cfg.Servers {
			if s.Name == server {
				servers = []ServerConfig{s}
			}
		}
		if servers == nil {
			return fmt.Errorf("server %q is not in the configuration", server)
		}
	}
	c.database(ctx)
	keys := c.identity(ctx)
	c.signers()
	for _, s := range servers {
		c.server(ctx, s)
	}
	if token != "" {
		c.token(servers, token, keys)
	}
	if c.failed {
		return errCheck
	}
	return nil
}

func (c *checker) database(ctx context.Context) {
	dsn, err := secret(c.cfg.DatabaseURLEnv)
	if err == nil && dsn == "" {
		err = errors.New(c.cfg.DatabaseURLEnv + " is not set")
	}
	if err != nil {
		c.fail("database", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	switch ready, err := pg.Probe(ctx, dsn); {
	case err != nil:
		c.fail("database", err.Error())
	case ready:
		c.ok("database", "connected, the tables exist")
	default:
		c.ok("database", "connected; serve will create the tables, for which its role needs CREATE")
	}
}

func (c *checker) identity(ctx context.Context) identity.KeySet {
	id := c.cfg.Identity
	if id == nil {
		c.warn("identity", "not configured: agents are only read from their tokens, and enforce mode refuses every call")
		return nil
	}
	keys, err := jwks.Fetch(ctx, id.JWKSURL, c.client)
	switch {
	case err != nil:
		c.fail("identity", "cannot read the keys at "+id.JWKSURL+": "+err.Error())
	case len(keys) == 0:
		c.fail("identity", "no usable signing key at "+id.JWKSURL)
	default:
		c.ok("identity", fmt.Sprintf("%d signing keys at %s", len(keys), id.JWKSURL))
	}
	if id.Introspection != nil {
		c.secret("identity.introspection", id.Introspection.ClientSecretEnv)
	}
	if id.Events != nil {
		c.secret("identity.events", id.Events.ClientSecretEnv)
	}
	return keys
}

func (c *checker) secret(what, env string) {
	if _, err := secretFor(what, env); err != nil {
		c.failed = true
		fmt.Fprintf(c.out, "FAIL  %s\n", err)
	}
}

func (c *checker) signers() {
	for _, k := range c.cfg.trust() {
		if k.Role == "human" && k.RetiredAfter == 0 && len(k.Classes) > 0 {
			return
		}
	}
	c.fail("keys", "no person's key: nobody can sign a grant. Make one with doorward keygen")
}

func (c *checker) server(ctx context.Context, s ServerConfig) {
	what := "server " + s.Name
	header, err := s.authorization()
	if err != nil {
		c.failed = true
		fmt.Fprintf(c.out, "FAIL  %s\n", err)
		return
	}
	tools, err := mcpclient.NewWith(s.Upstream, "doorward-check", header, c.client).List(ctx)
	if err != nil {
		hint := ""
		if errors.Is(err, mcpclient.ErrRefused) {
			hint = "; check the credential and credential_prefix"
		}
		c.fail(what, err.Error()+" from "+s.Upstream+hint)
		return
	}
	c.ok(what, fmt.Sprintf("%d tools at %s", len(tools), s.Upstream))
	if s.ObserveWithCredential {
		c.warn(what, "observe_with_credential: until it enforces, every agent with a valid token can do all the credential can")
	} else if header != "" {
		c.warn(what, "in observe mode agents' own tokens go to it; if it does not know them it answers 401 (observe_with_credential)")
	}
	if header == "" {
		c.warn(what, "no credential configured: the agents' own tokens go to it, also in enforce mode")
	} else if _, err := mcpclient.NewWith(s.Upstream, "doorward-check", "", c.client).List(ctx); err == nil {
		c.warn(what, "it lists its tools without a credential too: let only doorward reach it")
	}
}

func (c *checker) token(servers []ServerConfig, token string, keys identity.KeySet) {
	claims, readable := identity.ReadUnverified(token)
	if c.cfg.Identity == nil {
		if !readable {
			c.fail("token", "it is not a JWT, so its agent is unknown")
			return
		}
		c.warn("token", "read, not verified: "+agentOf(claims, identity.Names{}, identity.GradeAsserted))
		return
	}
	for _, s := range servers {
		what, aud := "token for "+s.Name, c.cfg.audience(s.Name)
		pol := identity.Policy{Issuer: c.cfg.Identity.Issuer, Audience: aud, Leeway: jwks.Leeway, AgentClaim: c.cfg.Identity.AgentClaim}
		verified, err := identity.Verify(token, keys, pol, now())
		if err != nil {
			c.fail(what, "refused: "+explainToken(err, claims, pol.Issuer, aud, pol.AgentClaim))
			continue
		}
		if a := c.cfg.Identity.names().Actor(verified, identity.GradeVerified, ""); a.Agent == "" {
			c.fail(what, "accepted, but it names no agent (act.sub, client_id or azp): no grant can match it")
			continue
		}
		c.ok(what, agentOf(verified, c.cfg.Identity.names(), identity.GradeVerified))
	}
}

func agentOf(c identity.Claims, by identity.Names, grade string) string {
	a := by.Actor(c, grade, "")
	s := fmt.Sprintf("agent %q", a.Agent)
	if a.Principal != "" {
		s += fmt.Sprintf(" for %q", a.Principal)
	}
	return s
}

// tokenFrom reads a bearer token from a file or a variable, never from
// the command line, where other users of the machine can see it.
func tokenFrom(file, env string) (string, error) {
	switch {
	case file != "":
		b, err := os.ReadFile(file) //nolint:gosec // the operator names the file
		return strings.TrimSpace(string(b)), err
	case env != "":
		return os.Getenv(env), nil
	}
	return "", nil
}
