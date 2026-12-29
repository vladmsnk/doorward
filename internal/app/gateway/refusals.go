package gateway

import (
	"context"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

const (
	// maxLate refusals wait for the journal, of at most maxLateBody bytes
	// each: together they bound what waiting costs in memory and what a
	// crash can lose. Beyond that a refusal waits for a place, and is
	// recorded first where the journal takes none.
	maxLate     = 1024
	maxLateBody = 64 << 10
	// lateAtOnce bounds how long one append keeps the journal from others.
	lateAtOnce = 64
	lateRetry  = time.Second
	lastTry    = 10 * time.Second
)

// refusals are answered already and wait to be recorded (R-5).
type refusals struct {
	mu      sync.Mutex
	on      bool
	stuck   bool
	waiting []journal.Late
	batch   int
	wake    chan struct{}
	// freed is closed when waiting gets shorter or the journal fails.
	freed chan struct{}
}

// RefuseFirst answers refusals before they are recorded, until the
// returned function is called: it writes those that wait. failed is told
// when the journal does not take them.
func (g *Gateway) RefuseFirst(failed func(waiting int, err error)) (stop func()) {
	l := &g.refusals
	l.mu.Lock()
	l.on, l.wake, l.freed = true, make(chan struct{}, 1), make(chan struct{})
	l.mu.Unlock()
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			var retry <-chan time.Time
			if err := g.recordRefusals(context.Background()); err != nil {
				failed(l.count(), err)
				retry = time.After(lateRetry)
			}
			select {
			case <-retry:
			case <-l.wakeUnless(retry != nil):
			case <-quit:
				return
			}
		}
	}()
	return func() {
		l.mu.Lock()
		l.on = false
		l.mu.Unlock()
		close(quit)
		<-done
		ctx, cancel := context.WithTimeout(context.Background(), lastTry)
		defer cancel()
		if err := g.recordRefusals(ctx); err != nil {
			failed(l.count(), err)
		}
	}
}

// RefusalsStuck reports whether the journal failed to take refusals that
// were answered.
func (g *Gateway) RefusalsStuck() bool {
	g.refusals.mu.Lock()
	defer g.refusals.mu.Unlock()
	return g.refusals.stuck
}

// recordLater takes a refusal to be recorded after its answer. What the
// model held back is recorded first: a person approves it by its number.
func (g *Gateway) recordLater(ctx context.Context, rec *record.Decision, at time.Time, size int) bool {
	l := &g.refusals
	if rec.Check != nil || size > maxLateBody || !l.taking() {
		return false
	}
	// A record that cannot be sealed must fail its own call, not hold up
	// all that wait behind it.
	if _, err := record.Seal(rec, 0, record.Genesis, at); err != nil {
		return false
	}
	rec.Head = record.Head{}
	ctx, cancel := context.WithTimeout(ctx, appendDeadline)
	defer cancel()
	return l.add(ctx, journal.Late{Decision: rec, At: at})
}

func (g *Gateway) recordRefusals(ctx context.Context) error {
	l := &g.refusals
	for {
		batch := l.first(lateAtOnce)
		if len(batch) == 0 {
			return nil
		}
		limited, cancel := context.WithTimeout(ctx, appendDeadline)
		err := g.j.AppendLate(limited, batch)
		cancel()
		l.wrote(len(batch), err)
		if err != nil {
			return err
		}
	}
}

func (l *refusals) taking() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.on
}

// add waits for a place while the journal takes records.
func (l *refusals) add(ctx context.Context, r journal.Late) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for l.on && !l.stuck && len(l.waiting) >= maxLate {
		freed := l.freed
		l.mu.Unlock()
		select {
		case <-freed:
		case <-ctx.Done():
		}
		l.mu.Lock()
		if ctx.Err() != nil {
			return false
		}
	}
	if !l.on || len(l.waiting) >= maxLate {
		return false
	}
	l.waiting = append(l.waiting, r)
	select {
	case l.wake <- struct{}{}:
	default:
	}
	return true
}

func (l *refusals) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.waiting)
}

// first gives the batch to write. After a failure it is the same batch,
// as AppendLate needs.
func (l *refusals) first(n int) []journal.Late {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.stuck {
		l.batch = min(n, len(l.waiting))
	}
	return l.waiting[:l.batch:l.batch]
}

func (l *refusals) wrote(n int, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stuck = err != nil; !l.stuck {
		clear(l.waiting[:n])
		l.waiting = l.waiting[n:]
	}
	close(l.freed)
	l.freed = make(chan struct{})
}

// wakeUnless is nil, which never wakes, while a retry is due.
func (l *refusals) wakeUnless(retry bool) <-chan struct{} {
	if retry {
		return nil
	}
	return l.wake
}
