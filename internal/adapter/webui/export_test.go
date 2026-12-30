package webui

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/audit"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// cutStore fails after it has handed over every line it has.
type cutStore struct{ *memstore.Store }

func (s cutStore) Scan(ctx context.Context, after int64, kinds []string, fn func([]byte) error) error {
	if err := s.Store.Scan(ctx, after, kinds, fn); err != nil {
		return err
	}
	return errDown
}

// A journal cut short still verifies as a chain, so an export that fails
// must not look like a complete one.
func TestCutExportFails(t *testing.T) {
	now := func() time.Time { return t0 }
	j := journal.New(cutStore{&memstore.Store{}}, now)
	if err := j.Append(context.Background(), &record.Gap{Missed: 1, From: record.Time(t0), To: record.Time(t0)}); err != nil {
		t.Fatal(err)
	}
	h, err := New(audit.New(j, nil, nil, nil, nil, now), "")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/export")
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if body, err := io.ReadAll(resp.Body); err == nil {
		t.Fatalf("a cut export arrived as a whole answer: %d %q", resp.StatusCode, body)
	}
}
