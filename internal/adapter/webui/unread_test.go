package webui

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/audit"
	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	"github.com/vladmsnk/doorward/internal/app/rules"
)

var errDown = errors.New("down")

// downStore and downProps stop answering reads once down is set.
type downStore struct {
	*memstore.Store
	down bool
}

func (s *downStore) Scan(ctx context.Context, after int64, kinds []string, fn func([]byte) error) error {
	if s.down {
		return errDown
	}
	return s.Store.Scan(ctx, after, kinds, fn)
}

type downProps struct {
	props
	down bool
}

func (p *downProps) List(ctx context.Context) ([]rules.Proposal, error) {
	if p.down {
		return nil, errDown
	}
	return p.props.List(ctx)
}

func TestPagesSayWhatCouldNotBeRead(t *testing.T) {
	ctx, now := context.Background(), func() time.Time { return t0 }
	store, pr := &downStore{Store: &memstore.Store{}}, &downProps{}
	j := journal.New(store, now)
	cat, err := catalog.Load(ctx, j)
	if err != nil {
		t.Fatal(err)
	}
	r, err := rules.Load(ctx, j, cat, pr, rules.Config{ProposalTTL: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(audit.New(j, cat, r, pr, nil, now), "secret")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	store.down, pr.down = true, true

	for path, want := range map[string]string{
		"/":              "The journal could not be read.",
		"/withdrawals":   "The journal could not be read.",
		"/withdrawals/1": "The journal could not be read.",
		"/calls":         "The journal could not be read.",
		"/proposals":     "Proposals could not be read.",
	} {
		if code, body := get(t, srv.URL+path, true); code != 500 || !strings.Contains(body, want) {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
}
