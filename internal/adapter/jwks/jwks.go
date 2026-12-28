// Package jwks fetches the identity provider's keys and verifies tokens
// with them.
package jwks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/app/standing"
	"github.com/vladmsnk/doorward/internal/domain/identity"
)

const (
	cacheFor     = 5 * time.Minute
	refetchAfter = 30 * time.Second
	maxJWKS      = 1 << 20
	// Leeway allows for clocks that differ (spec/identity.md).
	Leeway       = time.Minute
	fetchTimeout = 5 * time.Second
)

type Verifier struct {
	issuer   string
	url      string
	audience func(server string) string
	client   *http.Client
	now      func() time.Time
	// agentClaim is required in every token when set.
	agentClaim identity.AgentClaim

	mu       sync.Mutex
	inflight chan struct{}
	keys     identity.KeySet
	fetched  time.Time
	tried    time.Time
	failed   bool // the last fetch
}

func New(issuer, jwksURL string, audience func(string) string, client *http.Client, now func() time.Time) *Verifier {
	return &Verifier{issuer: issuer, url: jwksURL, audience: audience, client: client, now: now}
}

// NameAgentsBy refuses tokens without the claim from now on. Call it
// before the first Verify.
func (v *Verifier) NameAgentsBy(claim identity.AgentClaim) { v.agentClaim = claim }

// Verify checks a token with the cached keys, fetching them when they are
// old or the token names a key not yet seen. When the provider cannot be
// reached, the cached keys still serve (F-5).
func (v *Verifier) Verify(ctx context.Context, server, token string) (identity.Claims, error) {
	pol := identity.Policy{Issuer: v.issuer, Audience: v.audience(server), Leeway: Leeway, AgentClaim: v.agentClaim}
	keys := v.current(ctx, false)
	c, err := identity.Verify(token, keys, pol, v.now())
	if errors.Is(err, identity.ErrKid) {
		c, err = identity.Verify(token, v.current(ctx, true), pol, v.now())
	}
	return c, err
}

// VerifyEvent checks a security event of the same issuer with the same
// keys. An unknown key proves nothing while the keys cannot be fetched.
func (v *Verifier) VerifyEvent(ctx context.Context, token string, s identity.Stream) (identity.Event, error) {
	e, err := identity.VerifyEvent(token, v.current(ctx, false), v.issuer, s, v.now())
	if errors.Is(err, identity.ErrKid) {
		e, err = identity.VerifyEvent(token, v.current(ctx, true), v.issuer, s, v.now())
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if errors.Is(err, identity.ErrKid) && v.failed {
		return e, standing.ErrKeysUnread
	}
	return e, err
}

// current returns the cached keys and starts a fetch when they are stale.
// A fetch runs on its own, detached from any caller's context. Callers
// with usable keys do not wait for it; callers without them, or with a
// token naming an unknown key, wait for the fetch or their context.
func (v *Verifier) current(ctx context.Context, unknownKid bool) identity.KeySet {
	v.mu.Lock()
	now := v.now()
	stale := v.keys == nil || now.Sub(v.fetched) > cacheFor || unknownKid
	first := v.keys == nil && v.tried.IsZero()
	if v.inflight == nil && (first || (stale && now.Sub(v.tried) > refetchAfter)) {
		v.tried = now
		v.inflight = make(chan struct{})
		go v.refresh(context.WithoutCancel(ctx), v.inflight, now)
	}
	wait, keys := v.inflight, v.keys
	v.mu.Unlock()
	if wait == nil || (keys != nil && !unknownKid) {
		return keys
	}
	select {
	case <-wait:
	case <-ctx.Done():
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.keys
}

func (v *Verifier) refresh(ctx context.Context, done chan struct{}, started time.Time) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	ks, err := v.fetch(ctx)
	cancel()
	v.mu.Lock()
	v.failed = err != nil
	if err == nil {
		v.keys, v.fetched = ks, started
	}
	v.inflight = nil
	v.mu.Unlock()
	close(done)
}

func (v *Verifier) fetch(ctx context.Context) (identity.KeySet, error) {
	return Fetch(ctx, v.url, v.client)
}

// Fetch reads the key set at url once.
func Fetch(ctx context.Context, url string, client *http.Client) (identity.KeySet, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKS))
	if err != nil {
		return nil, err
	}
	return identity.ParseJWKS(body)
}
