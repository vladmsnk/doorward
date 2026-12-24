// Package standing knows whether verified tokens still stand with the
// identity provider that issued them (spec/identity.md).
package standing

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/domain/identity"
)

// Asker asks the provider whether a token is active (RFC 7662).
type Asker interface {
	Active(ctx context.Context, token string) (bool, error)
}

const (
	// fresh is how long an answer counts without asking again.
	fresh = 2 * time.Second
	// usable is how long it counts when the provider does not answer (F-15).
	usable = 30 * time.Second
	// patience is how long a call waits for an answer.
	patience = 2 * time.Second
	// maxAsking bounds the questions to a provider in trouble, but for
	// those that no remembered answer can do without.
	maxAsking = 64
)

// Introspection remembers the provider's answers by the token's hash.
type Introspection struct {
	ask Asker
	now func() time.Time

	mu    sync.Mutex
	known map[[32]byte]*answer
	// failed is when a question about any token last got no answer.
	failed time.Time
	purged time.Time
	// trouble is why the last question got no answer.
	trouble error
	// yes and no count the answers, asking the questions under way.
	yes, no, asking int
}

// ErrNeverActive: providers also call a token inactive when the client
// that asks may not know about it.
var ErrNeverActive = errors.New("the provider called every token inactive so far; if they are not revoked, its client for doorward may not ask about them (Keycloak: it must be in the token's audience)")

// Trouble is what an operator should know about the last answers.
func (i *Introspection) Trouble() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.trouble == nil && i.yes == 0 && i.no > 0 {
		return ErrNeverActive
	}
	return i.trouble
}

type answer struct {
	active    bool
	at        time.Time // of the last answer; zero: never answered
	withdrawn time.Time // of the first "not active" since the last "active"
	failed    time.Time // of the last question if it got no answer
	expires   time.Time
	asking    chan struct{}
}

func NewIntrospection(ask Asker, now func() time.Time) *Introspection {
	return &Introspection{ask: ask, now: now, known: map[[32]byte]*answer{}}
}

// Standing answers from memory when it can. One question per token is
// under way at a time; it does not end with the call that started it.
func (i *Introspection) Standing(ctx context.Context, token string, c identity.Claims) error {
	key := sha256.Sum256([]byte(token))
	i.mu.Lock()
	now := i.now()
	i.purge(now)
	a := i.known[key]
	if a == nil {
		a = &answer{}
		if c.Exp != nil {
			a.expires = time.Unix(int64(*c.Exp), 0)
		}
		i.known[key] = a
	}
	limit := fresh
	if now.Sub(a.failed) < fresh {
		limit = usable
	}
	if known, err := a.verdict(now, limit); known {
		i.mu.Unlock()
		return err
	}
	remembered, err := a.verdict(now, usable)
	trouble := now.Sub(i.failed) < fresh && remembered
	if a.asking == nil && (!trouble || i.asking < maxAsking) {
		a.asking = make(chan struct{})
		i.asking++
		go i.question(context.WithoutCancel(ctx), token, a)
	}
	asking := a.asking
	// With a provider in trouble a call does not wait for the answer. The
	// question goes on, so that trouble with one token delays no other.
	if trouble {
		i.mu.Unlock()
		return err
	}
	i.mu.Unlock()
	select {
	case <-asking:
	case <-ctx.Done():
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if known, err := a.verdict(i.now(), usable); known {
		return err
	}
	return gateway.ErrProviderUnreachable
}

// verdict is what an answer no older than limit says. When the provider
// does not answer, "not active" goes on counting: it was taken back.
func (a *answer) verdict(now time.Time, limit time.Duration) (known bool, err error) {
	old := now.Sub(a.at) >= limit
	switch {
	case a.at.IsZero() || (old && (a.active || limit == fresh)):
		return false, nil
	case a.active:
		return true, nil
	default:
		return true, gateway.Withdrawn{At: a.withdrawn}
	}
}

func (i *Introspection) question(ctx context.Context, token string, a *answer) {
	ctx, cancel := context.WithTimeout(ctx, patience)
	active, err := i.ask.Active(ctx, token)
	cancel()
	i.mu.Lock()
	defer i.mu.Unlock()
	now := i.now()
	i.trouble = err
	if err != nil {
		a.failed, i.failed = now, now
	} else {
		if !active && (a.active || a.at.IsZero()) {
			a.withdrawn = now
		}
		a.active, a.at, a.failed = active, now, time.Time{}
		if active {
			i.yes++
		} else {
			i.no++
		}
	}
	close(a.asking)
	a.asking = nil
	i.asking--
}

// purge forgets, now and then, answers that no longer count.
func (i *Introspection) purge(now time.Time) {
	if now.Sub(i.purged) < usable {
		return
	}
	i.purged = now
	for k, a := range i.known {
		if known, _ := a.verdict(now, usable); a.asking == nil && (!known || now.After(a.expires.Add(time.Minute))) {
			delete(i.known, k)
		}
	}
}
