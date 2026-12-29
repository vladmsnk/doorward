package gateway

import (
	"context"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/policy"
)

// slowStore takes a record only once release is closed.
type slowStore struct {
	journal.Store
	release chan struct{}
}

func (s slowStore) Append(ctx context.Context, seal func(int64, string) ([]byte, error)) error {
	<-s.release
	return s.Store.Append(ctx, seal)
}

func TestSettleWaitsForStopRecordsUnderWay(t *testing.T) {
	for _, mode := range []string{policy.Enforce, policy.Observe} {
		t.Run(mode, func(t *testing.T) {
			f := liveSetup(t, mode)
			v, c := f.decide(t), newConn()
			f.g.Track(v, c)
			slow := slowStore{f.store, make(chan struct{})}
			f.g.RecordStopsIn(journal.New(slow, func() time.Time { return t0 }))
			f.apply(f.with(f.state, denyBuild))

			short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			if f.g.Settle(short) {
				t.Fatal("settled while a stop record was under way")
			}
			close(slow.release)
			long, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if !f.g.Settle(long) || len(f.stops(t)) != 1 {
				t.Fatalf("settled with %d stop records", len(f.stops(t)))
			}
		})
	}
}
