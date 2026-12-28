package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/domain/identity"
)

// explainToken says in one line why a token was refused and what to
// change. The claims are as the sender wrote them; the token itself never
// appears.
func explainToken(err error, c identity.Claims, issuer, audience string, by identity.AgentClaim) string {
	switch {
	case errors.Is(err, identity.ErrForm):
		return "it is not a JWT; send an access token of " + issuer + ", not the tool server's own token"
	case errors.Is(err, identity.ErrAudience):
		return fmt.Sprintf("its aud is %s, and must contain %q; have the identity provider add that audience to the agent's tokens", quoted(c.Aud...), audience)
	case errors.Is(err, identity.ErrIssuer):
		return fmt.Sprintf("its iss is %s, and identity.issuer is %q; the two must be equal to the character", quoted(c.Iss), issuer)
	case errors.Is(err, identity.ErrExpired):
		if c.Exp == nil {
			return "it has no exp"
		}
		return "it expired at " + time.Unix(int64(*c.Exp), 0).UTC().Format(time.RFC3339)
	case errors.Is(err, identity.ErrNotYet):
		return "its nbf or iat is in the future; compare the clocks of doorward and the identity provider"
	case errors.Is(err, identity.ErrAgent):
		return fmt.Sprintf("it has no claim %q, which identity.agent_claim takes the agent's name from", by)
	case errors.Is(err, identity.ErrKid):
		return "it is signed with a key that is not in identity.jwks_url, or that address could not be read"
	case errors.Is(err, identity.ErrAlg), errors.Is(err, identity.ErrKeyType):
		return "its signature algorithm is not accepted; use RS256, PS256, ES256 or EdDSA"
	}
	return err.Error()
}

const maxQuoted = 200

func quoted(values ...string) string {
	if strings.Join(values, "") == "" {
		return "missing"
	}
	s := fmt.Sprintf("%q", values)
	if len(values) == 1 {
		s = fmt.Sprintf("%q", values[0])
	}
	if len(s) > maxQuoted {
		s = s[:maxQuoted] + "…"
	}
	return s
}

// explaining logs why tokens are refused: the agent gets a bare 401, and
// the record says only "unauthenticated". One line a minute for each
// server and reason, whatever is sent.
type explaining struct {
	gateway.Verifier
	issuer     string
	agentClaim identity.AgentClaim
	audience   func(server string) string
	log        *slog.Logger
	now        func() time.Time

	mu   sync.Mutex
	said map[string]time.Time
}

func (e *explaining) Verify(ctx context.Context, server, token string) (identity.Claims, error) {
	c, err := e.Verifier.Verify(ctx, server, token)
	if err != nil && e.due(server+" "+err.Error()) {
		unproven, _ := identity.ReadUnverified(token)
		e.log.Warn("token refused", "server", server, "why", explainToken(err, unproven, e.issuer, e.audience(server), e.agentClaim))
	}
	return c, err
}

func (e *explaining) due(key string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	if last, ok := e.said[key]; ok && now.Sub(last) < time.Minute {
		return false
	}
	e.said[key] = now
	return true
}
