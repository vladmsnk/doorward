package standing

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/domain/identity"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) pass(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

var errDown = errors.New("down")

type provider struct {
	asked  atomic.Int64
	answer atomic.Value // "yes", "no" or "down"
	hold   chan struct{}
}

func (p *provider) Active(ctx context.Context, _ string) (bool, error) {
	p.asked.Add(1)
	if p.hold != nil {
		select {
		case <-p.hold:
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	switch p.answer.Load() {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	}
	return false, errDown
}

func told(err error) string {
	switch {
	case err == nil:
		return "yes"
	case errors.As(err, new(gateway.Withdrawn)):
		return "no"
	case errors.Is(err, gateway.ErrProviderUnreachable):
		return "unreachable"
	}
	return err.Error()
}

// TestAnswersOverTime walks one token through what a provider may say and
// not say, one step after another.
func TestAnswersOverTime(t *testing.T) {
	c, p := &clock{t: time.Unix(1_800_000_000, 0)}, &provider{}
	i := NewIntrospection(p, c.now)
	exp := float64(c.t.Unix() + 3600)
	steps := []struct {
		name  string
		after time.Duration
		says  string
		want  string
		asks  int64
	}{
		{"first call asks", 0, "yes", "yes", 1},
		{"answered from memory", time.Second, "no", "yes", 0},
		{"asked again after 2 s", time.Second, "no", "no", 1},
		{"re-enabled at the provider", 3 * time.Second, "yes", "yes", 1},
		{"provider down, last answer counts", 3 * time.Second, "down", "yes", 1},
		{"not asked at every call while it is down", time.Second, "down", "yes", 0},
		{"still counts after 29 s", 25 * time.Second, "down", "yes", 1},
		{"no longer after 30 s", time.Second, "down", "unreachable", 1},
		{"answers again", time.Second, "no", "no", 1},
		{"down, and a withdrawal goes on counting", 10 * time.Minute, "down", "no", 1},
	}
	for _, s := range steps {
		c.pass(s.after)
		p.answer.Store(s.says)
		before := p.asked.Load()
		if got := told(i.Standing(context.Background(), "t", identity.Claims{Exp: &exp})); got != s.want {
			t.Fatalf("%s: %s, want %s", s.name, got, s.want)
		}
		if n := p.asked.Load() - before; n != s.asks {
			t.Fatalf("%s: asked %d times, want %d", s.name, n, s.asks)
		}
	}
}

func TestATokenNeverAnsweredForIsUnreachable(t *testing.T) {
	c, p := &clock{t: time.Unix(1_800_000_000, 0)}, &provider{}
	p.answer.Store("down")
	i := NewIntrospection(p, c.now)
	if got := told(i.Standing(context.Background(), "new", identity.Claims{})); got != "unreachable" {
		t.Fatal(got)
	}
}

func TestWithdrawnKeepsItsTime(t *testing.T) {
	c, p := &clock{t: time.Unix(1_800_000_000, 0)}, &provider{}
	p.answer.Store("no")
	i := NewIntrospection(p, c.now)
	first := c.now()
	for range 3 {
		var w gateway.Withdrawn
		if err := i.Standing(context.Background(), "t", identity.Claims{}); !errors.As(err, &w) || !w.At.Equal(first) || w.Event != "" {
			t.Fatalf("%v at %v", err, w.At)
		}
		c.pass(5 * time.Second)
	}
}

// TestOneQuestionPerTokenAtATime: a hundred calls wait for one answer,
// and it does not end with the call that asked.
func TestOneQuestionPerTokenAtATime(t *testing.T) {
	c, p := &clock{t: time.Unix(1_800_000_000, 0)}, &provider{hold: make(chan struct{})}
	p.answer.Store("yes")
	i := NewIntrospection(p, c.now)
	gone, leave := context.WithCancel(context.Background())
	first := make(chan string, 1)
	go func() { first <- told(i.Standing(gone, "t", identity.Claims{})) }()
	for p.asked.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	leave()
	if got := <-first; got != "unreachable" {
		t.Fatalf("a caller that left got %s", got)
	}
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if got := told(i.Standing(context.Background(), "t", identity.Claims{})); got != "yes" {
				t.Error(got)
			}
		})
	}
	time.Sleep(20 * time.Millisecond)
	close(p.hold)
	wg.Wait()
	if n := p.asked.Load(); n != 1 {
		t.Fatalf("asked %d times", n)
	}
}

func TestOldAnswersAreForgotten(t *testing.T) {
	c, p := &clock{t: time.Unix(1_800_000_000, 0)}, &provider{}
	p.answer.Store("yes")
	i := NewIntrospection(p, c.now)
	exp := float64(c.t.Unix() + 60)
	for _, tok := range []string{"a", "b", "c"} {
		_ = i.Standing(context.Background(), tok, identity.Claims{Exp: &exp})
	}
	p.answer.Store("no")
	_ = i.Standing(context.Background(), "d", identity.Claims{Exp: &exp})
	c.pass(time.Minute)
	_ = i.Standing(context.Background(), "e", identity.Claims{Exp: &exp})
	if len(i.known) != 2 {
		t.Fatalf("%d answers kept, want the withdrawn one and the new one", len(i.known))
	}
	c.pass(2 * time.Minute)
	_ = i.Standing(context.Background(), "f", identity.Claims{Exp: &exp})
	if len(i.known) != 1 {
		t.Fatalf("%d answers kept after every token expired", len(i.known))
	}
}

func TestTrouble(t *testing.T) {
	c, p := &clock{t: time.Unix(1_800_000_000, 0)}, &provider{}
	i := NewIntrospection(p, c.now)
	if err := i.Trouble(); err != nil {
		t.Errorf("before any question: %v", err)
	}
	for _, x := range []struct {
		says string
		want error
	}{{"down", errDown}, {"no", ErrNeverActive}, {"yes", nil}, {"no", nil}, {"down", errDown}, {"yes", nil}} {
		p.answer.Store(x.says)
		_ = i.Standing(context.Background(), "t", identity.Claims{})
		if err := i.Trouble(); !errors.Is(err, x.want) {
			t.Errorf("after %q: %v", x.says, err)
		}
		c.pass(3 * time.Second)
	}
}

// oneBad gets an error for one token and an answer for every other.
type oneBad struct{ revoked atomic.Bool }

func (p *oneBad) Active(_ context.Context, token string) (bool, error) {
	if token == "bad" {
		return false, errDown
	}
	return !p.revoked.Load(), nil
}

// TestAFailingTokenDelaysNoOther (W-3): the provider may fail on one
// token for ever.
func TestAFailingTokenDelaysNoOther(t *testing.T) {
	c, p := &clock{t: time.Unix(1_800_000_000, 0)}, &oneBad{}
	i := NewIntrospection(p, c.now)
	ask := func(token string) error { return i.Standing(context.Background(), token, identity.Claims{}) }
	if err := ask("good"); err != nil {
		t.Fatal(err)
	}
	_ = ask("bad")
	p.revoked.Store(true)
	for s := 1; s <= 4; s++ {
		c.pass(time.Second)
		_ = ask("bad")
		if errors.As(ask("good"), new(gateway.Withdrawn)) {
			return
		}
		time.Sleep(20 * time.Millisecond) // for the question under way
	}
	t.Fatal("revoked, and still good after 4 s")
}

// TestAProviderInTroubleIsSpared: remembered answers do for most tokens.
func TestAProviderInTroubleIsSpared(t *testing.T) {
	var under, most atomic.Int64
	down := false
	c := &clock{t: time.Unix(1_000_000, 0)}
	i := NewIntrospection(askFunc(func(ctx context.Context, _ string) (bool, error) {
		if !down {
			return true, nil
		}
		if n := under.Add(1); n > most.Load() {
			most.Store(n)
		}
		<-ctx.Done()
		under.Add(-1)
		return false, ctx.Err()
	}), c.now)
	const tokens = 10 * maxAsking
	for n := range tokens {
		if err := i.Standing(context.Background(), fmt.Sprint(n), identity.Claims{}); err != nil {
			t.Fatal(err)
		}
	}
	c.pass(fresh)
	down = true
	i.failed = c.now()
	for n := range tokens {
		if err := i.Standing(context.Background(), fmt.Sprint(n), identity.Claims{}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if n := most.Load(); n != maxAsking {
		t.Errorf("%d questions at once", n)
	}
}

type askFunc func(context.Context, string) (bool, error)

func (f askFunc) Active(ctx context.Context, token string) (bool, error) { return f(ctx, token) }
