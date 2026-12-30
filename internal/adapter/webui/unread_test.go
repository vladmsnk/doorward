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
	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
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

// Whoever signs a patch must not read "nothing changes" when nobody could
// tell what it changes.
func TestProposalWithoutAReplaySaysSo(t *testing.T) {
	ctx, now := context.Background(), func() time.Time { return t0 }
	store := &downStore{Store: &memstore.Store{}}
	payload, err := canonical.Marshal(patch.Patch{Type: patch.Type, Class: patch.Narrow, Issued: t0.Format(time.RFC3339),
		Rules: []policy.Rule{{Agent: "bot", Server: "ci", Ops: []string{"x"}, Effect: policy.Deny}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := patch.Parse(payload); err != nil {
		t.Fatal(err)
	}
	pr := &props{m: []rules.Proposal{{Digest: strings.Repeat("a", 64), Status: rules.StatusPending, Payload: payload, Created: t0}}}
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
	store.down = true

	code, body := get(t, srv.URL+"/proposals", true)
	if code != 200 || strings.Contains(body, "No recorded call would change.") || !strings.Contains(body, "could not be worked out") {
		t.Fatalf("%d %s", code, body)
	}
}
