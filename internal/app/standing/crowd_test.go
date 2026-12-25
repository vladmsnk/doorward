package standing

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// busyStore takes a while for each append, one at a time.
type busyStore struct {
	*memstore.Store
	delay atomic.Int64
	turn  chan struct{}
}

func (s *busyStore) Append(ctx context.Context, seal func(int64, string) ([]byte, error)) error {
	return s.AppendUnless(ctx, nil, 0, seal)
}

func (s *busyStore) AppendUnless(ctx context.Context, kinds []string, after int64, seal func(int64, string) ([]byte, error)) error {
	s.turn <- struct{}{}
	defer func() { <-s.turn }()
	select {
	case <-time.After(time.Duration(s.delay.Load())):
	case <-ctx.Done():
		return ctx.Err()
	}
	return s.Store.AppendUnless(ctx, kinds, after, seal)
}

// subject reads a token as the name of its person.
type subject struct{}

func (subject) Verify(_ context.Context, _, token string) (identity.Claims, error) {
	return identity.Claims{Sub: token, Sid: "sid-" + token, ClientID: "deploy-bot", Iat: at(1_000_000_000), Exp: at(4_000_000_000)}, nil
}

type fixed struct{ s *policy.State }

func (r fixed) Current() *policy.State { return r.s }
func (fixed) Err() error               { return nil }

type conn struct{ closed, told atomic.Int64 }

func (c *conn) Close() (gateway.Progress, bool) {
	c.closed.Store(time.Now().UnixNano())
	return gateway.Progress{Connection: record.ConnClosed, Answer: record.AnswerNone}, true
}
func (c *conn) Cancel(context.Context) string { return record.CancelNotNeeded }
func (c *conn) Stopped(gateway.Stopped)       { c.told.Store(time.Now().UnixNano()) }
func (c *conn) Progress() (gateway.Progress, bool) {
	return gateway.Progress{Connection: record.ConnLeftOpen, Answer: record.AnswerNone}, true
}

// guarded is a gateway that enforces rules under which deploy-bot builds.
func guarded(store journal.Store) (*gateway.Gateway, *journal.Journal) {
	j := journal.New(store, time.Now)
	cat, _ := catalog.Load(context.Background(), j)
	s := policy.Genesis()
	s.Modes["ci"] = policy.Enforce
	s.Rules = []policy.Active{{ID: "g/0", Rule: policy.Rule{Agent: "deploy-bot", Server: "ci", Ops: []string{"build"}, Effect: policy.Allow}}}
	var n atomic.Int64
	return gateway.New(j, cat, fixed{s}, subject{}, time.Now, func() string { return fmt.Sprintf("%016x", n.Add(1)) }), j
}

// TestManyStopsDelayNoOtherEvent (W-3): one person's 300 calls end, and
// their records take 7 s to write. The next person's call must not wait
// for that, nor must an agent for its answer.
func TestManyStopsDelayNoOtherEvent(t *testing.T) {
	store := &busyStore{Store: &memstore.Store{}, turn: make(chan struct{}, 1)}
	g, j := guarded(store)
	src := &transmitter{pending: map[string]string{}, refused: map[string]error{}}
	e := NewEvents(issuer, src, words{time.Now}, g, j, time.Now)
	g.WithProvider(Provider{Events: e})
	if _, err := e.Round(context.Background()); err != nil {
		t.Fatal(err)
	}
	call := func(person string) *conn {
		v := g.Decide(context.Background(), gateway.Request{Server: "ci", HTTPMethod: "POST", Authorization: "Bearer " + person,
			Body: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"build","arguments":{}}}`)})
		if !v.Forward {
			t.Fatalf("%d %s", v.Status, v.Body)
		}
		c := &conn{}
		g.Track(v, c)
		return c
	}
	var crowd []*conn
	for range 300 {
		crowd = append(crowd, call("anna"))
	}
	bert, carl := call("bert"), call("carl")
	store.delay.Store(int64(25 * time.Millisecond))
	src.pending = map[string]string{"1": "person anna", "2": "person bert"}
	begin := time.Now()
	since := func(at *atomic.Int64) time.Duration { return time.Unix(0, at.Load()).Sub(begin) }
	if _, err := e.Round(context.Background()); err != nil {
		t.Fatal(err)
	}
	src.pending["3"] = "person carl"
	if _, err := e.Round(context.Background()); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]*conn{"the same batch": bert, "the next batch": carl} {
		if c.closed.Load() == 0 || since(&c.closed) > 3*time.Second {
			t.Errorf("an event of %s stopped its call after %v", name, since(&c.closed))
		}
	}
	for time.Since(begin) < 3*time.Second {
		time.Sleep(50 * time.Millisecond)
	}
	waiting := 0
	for _, c := range crowd {
		if c.told.Load() == 0 {
			waiting++
		}
	}
	if waiting > 0 {
		t.Errorf("%d agents of 300 have no answer after 3 s", waiting)
	}
}
