package catalog

import (
	"context"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// pausedStore holds a scan between reading its lines and handing them
// over, as a slow database read would.
type pausedStore struct {
	*memstore.Store
	read, resume chan struct{}
}

func (s *pausedStore) Scan(ctx context.Context, after int64, kinds []string, fn func([]byte) error) error {
	var lines [][]byte
	err := s.Store.Scan(ctx, after, kinds, func(l []byte) error { lines = append(lines, l); return nil })
	if s.read != nil {
		s.read <- struct{}{}
		<-s.resume
	}
	for _, l := range lines {
		if err := fn(l); err != nil {
			return err
		}
	}
	return err
}

func TestRefreshDoesNotUndoANewerToolSet(t *testing.T) {
	ctx := context.Background()
	store := &pausedStore{Store: &memstore.Store{}}
	j := journal.New(store, func() time.Time { return time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC) })
	mine, _ := Load(ctx, j)
	other, _ := Load(ctx, j)
	older := []record.Tool{{Name: "getJobs", Digest: "1"}}
	newer := []record.Tool{{Name: "getJobs", Digest: "2"}}
	if err := other.Saw(ctx, "jenkins", older); err != nil {
		t.Fatal(err)
	}
	store.read, store.resume = make(chan struct{}), make(chan struct{})
	done := make(chan error)
	go func() { done <- mine.Refresh(ctx) }()
	<-store.read
	store.read = nil
	if err := mine.Saw(ctx, "jenkins", newer); err != nil {
		t.Fatal(err)
	}
	close(store.resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := mine.Tool("jenkins", "getJobs"); got == nil || got.Digest != "2" {
		t.Fatalf("a refresh that read an older record replaced the newer tool set: %+v", got)
	}
	if err := mine.Refresh(ctx); err != nil || mine.Tool("jenkins", "getJobs").Digest != "2" {
		t.Fatalf("after a full refresh: %v", err)
	}
}
