package gateway

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Provider tells whether the identity provider took a verified token
// back. It answers nil, a Withdrawn or ErrProviderUnreachable; it can
// never make an invalid token valid (W-6).
type Provider interface {
	Standing(ctx context.Context, token string, c identity.Claims) error
	// Covered says, from memory alone, whether a security event covers
	// the token of a request that is about to be forwarded.
	Covered(c identity.Claims) (Withdrawn, bool)
}

// Withdrawn is the answer that a token no longer stands since At, by a
// security event or, when Event is empty, by a token check.
type Withdrawn struct {
	Event string
	At    time.Time
	// Recorded is closed once the event's record is written or waits to
	// be; nil if it is written. A stop never lies before its cause.
	Recorded <-chan struct{}
}

func (Withdrawn) Error() string { return "gateway: the identity provider withdrew the token" }

var ErrProviderUnreachable = errors.New("gateway: the identity provider does not answer")

// WhyRevoked tells an agent that the identity provider ended its request.
const WhyRevoked = "revoked"

// WithProvider has verified tokens checked with p.
func (g *Gateway) WithProvider(p Provider) { g.provider = p }

// expiryMargin is how long before a token's exp "not active" stops
// meaning "withdrawn": the provider's clock may be ahead, and expiry
// alone withdraws nothing (W-2).
const expiryMargin = 5 * time.Second

func expiring(c identity.Claims, now time.Time) bool {
	return c.Exp == nil || float64(now.Add(expiryMargin).UnixMilli())/1000 >= *c.Exp
}

// standing asks the provider about a new call's token.
func (g *Gateway) standing(ctx context.Context, token string, c identity.Claims) error {
	if g.provider == nil {
		return nil
	}
	err := g.provider.Standing(ctx, token, c)
	var w Withdrawn
	if errors.As(err, &w) && w.Event == "" && expiring(c, g.now()) {
		return identity.ErrExpired
	}
	return err
}

// ErrChecksTakeLong: the limit of spec/withdrawal.md for a token found
// inactive cannot be kept.
var ErrChecksTakeLong = errors.New("asking about the token of every running request takes too long, so revoked ones are noticed late")

// roundLimit leaves time to notice, stop and record within 5 s.
const roundLimit = 3 * time.Second

// maxAsking bounds the questions to the provider under way at once.
const maxAsking = 64

// CheckTokens asks about the token of every running request and stops the
// requests of those withdrawn. It returns ErrProviderUnreachable when an
// answer is missing; such requests go on. ErrChecksTakeLong tells of too
// many tokens for the time the provider takes.
func (g *Gateway) CheckTokens(ctx context.Context) error {
	if g.provider == nil {
		return nil
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failed error
	began := time.Now()
	slots := make(chan struct{}, maxAsking)
	for token, calls := range g.running.byToken(g.now()) {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			err := g.checkToken(ctx, token, calls)
			mu.Lock()
			defer mu.Unlock()
			failed = errors.Join(failed, err)
		})
	}
	wg.Wait()
	if failed != nil {
		return ErrProviderUnreachable
	}
	if time.Since(began) > roundLimit {
		return ErrChecksTakeLong
	}
	return nil
}

func (g *Gateway) checkToken(ctx context.Context, token string, calls []*tracked) error {
	claims := calls[0].claims
	if expiring(claims, g.now()) {
		return nil
	}
	var w Withdrawn
	if err := g.provider.Standing(ctx, token, claims); !errors.As(err, &w) {
		return err
	}
	if w.Event == "" && expiring(claims, g.now()) {
		return nil
	}
	for _, t := range calls {
		g.stopForToken(t, w)
	}
	return nil
}

func (g *Gateway) stopForToken(t *tracked, w Withdrawn) {
	state := g.stateFor(t.call.Server, g.rules.Current())
	rec := record.Stop{Cause: record.CauseToken, Rules: state.Version, Reason: record.ReasonTokenRevoked}
	if w.Event != "" {
		rec.Cause, rec.Source = record.CauseEvent, w.Event
	}
	g.stop(t, state.Mode(t.call.Server) == policy.Enforce, WhyRevoked, rec, w.At, w.Recorded)
}

// StopCovered stops the running requests whose token an event covers.
// The caller must know the event before, so that Covered finds it for a
// request that is not tracked yet.
func (g *Gateway) StopCovered(covers func(identity.Claims) bool, w Withdrawn) {
	for _, t := range g.running.all(g.now()) {
		if covers(t.claims) {
			g.stopForToken(t, w)
		}
	}
}

// RecordSignal writes the record of an accepted event unless another
// instance did, whose record can only lie behind after. False: it waits
// for the journal, as stop records do (F-14).
func (g *Gateway) RecordSignal(sig *record.Signal, after int64) bool {
	return g.inTurn(sig, after, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), appendDeadline)
		defer cancel()
		if err := g.flushGap(ctx); err != nil {
			return err
		}
		return g.writeOnce(ctx, sig, &onceWritten{last: after, keys: map[string]bool{}})
	})
}
