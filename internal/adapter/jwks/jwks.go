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

	"github.com/vladmsnk/doorward/internal/domain/identity"
)

const (
	cacheFor     = 5 * time.Minute
	refetchAfter = 30 * time.Second
	maxJWKS      = 1 << 20
	leeway       = time.Minute
	fetchTimeout = 5 * time.Second
)

type Verifier struct {
	issuer   string
	url      string
	audience func(server string) string
	client   *http.Client
	now      func() time.Time

	mu       sync.Mutex
	fetching bool
	keys     identity.KeySet
	fetched  time.Time
	tried    time.Time
}

func New(issuer, jwksURL string, audience func(string) string, client *http.Client, now func() time.Time) *Verifier {
	return &Verifier{issuer: issuer, url: jwksURL, audience: audience, client: client, now: now}
}

// Verify checks a token with the cached keys, fetching them when they are
// old or the token names a key not yet seen. When the provider cannot be
// reached, the cached keys still serve (F-5).
func (v *Verifier) Verify(ctx context.Context, server, token string) (identity.Claims, error) {
	pol := identity.Policy{Issuer: v.issuer, Audience: v.audience(server), Leeway: leeway}
	keys := v.current(ctx, false)
	c, err := identity.Verify(token, keys, pol, v.now())
	if errors.Is(err, identity.ErrKid) {
		c, err = identity.Verify(token, v.current(ctx, true), pol, v.now())
	}
	return c, err
}

// current returns the cached keys, fetching new ones first when they are
// stale. One caller fetches at a time, without holding the lock, so a
// slow provider delays only that caller.
func (v *Verifier) current(ctx context.Context, unknownKid bool) identity.KeySet {
	v.mu.Lock()
	now := v.now()
	stale := v.keys == nil || now.Sub(v.fetched) > cacheFor || unknownKid
	first := v.keys == nil && v.tried.IsZero()
	due := first || (stale && now.Sub(v.tried) > refetchAfter)
	if v.fetching || !due {
		keys := v.keys
		v.mu.Unlock()
		return keys
	}
	v.fetching, v.tried = true, now
	v.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	ks, err := v.fetch(ctx)
	cancel()
	v.mu.Lock()
	defer v.mu.Unlock()
	v.fetching = false
	if err == nil {
		v.keys, v.fetched = ks, now
	}
	return v.keys
}

func (v *Verifier) fetch(ctx context.Context) (identity.KeySet, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", v.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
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
