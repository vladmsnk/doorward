package rules

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
)

func deny(agent string) patch.Patch {
	return patch.Patch{Type: patch.Type, Class: patch.Narrow, Issued: t0.Format(time.RFC3339),
		Rules: []policy.Rule{{Agent: agent, Server: "ci", Ops: []string{policy.Any}, Effect: policy.Deny}}}
}

func TestChangesAreToldOnceInOrderAndNotForRefusals(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	other, err := Load(ctx, g.j, mustCatalog(t, g), nil, g.config, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	var here, there [][]policy.Change
	if _, err := g.r.Submit(ctx, signed(t, widen(), "anna", g.anna)); err != nil {
		t.Fatal(err)
	}
	g.r.OnChange(func(cs []policy.Change) { here = append(here, cs) })
	other.OnChange(func(cs []policy.Change) { there = append(there, cs) })
	var digests []string
	for _, agent := range []string{"one", "two"} {
		res, err := g.r.Submit(ctx, signed(t, deny(agent), "anna", g.anna))
		if err != nil || res.Status != StatusAccepted {
			t.Fatalf("%v %+v", err, res)
		}
		digests = append(digests, res.Digest)
	}
	if res, _ := g.r.Submit(ctx, signed(t, deny("one"), "anna", g.anna)); res.Status == StatusAccepted {
		t.Fatal("accepted twice")
	}
	if len(here) != 2 || here[0][0].Patch != digests[0] || here[1][0].Patch != digests[1] || !here[0][0].At.Equal(t0) || here[1][0].State != g.r.Current() {
		t.Fatalf("told here: %+v", here)
	}
	for range 2 {
		if err := other.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// Three patches read at once are told at once, the first of them the
	// one accepted before OnChange.
	if len(there) != 1 || len(there[0]) != 3 || there[0][1].Patch != digests[0] || there[0][2].Patch != digests[1] || there[0][2].State.Version != g.r.Current().Version {
		t.Fatalf("told there: %+v", there)
	}
}

// TestAChangeMaySubmitAndReadRules: whoever is told holds no lock against
// the rule set, and concurrent submissions are told in their order.
func TestAChangeMaySubmitAndReadRules(t *testing.T) {
	g := setup(t)
	ctx := context.Background()
	var mu sync.Mutex
	var versions []string
	g.r.OnChange(func(cs []policy.Change) {
		_ = g.r.Keys()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range cs {
			versions = append(versions, c.State.Version)
		}
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for _, agent := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
			wg.Go(func() {
				if _, err := g.r.Submit(ctx, signed(t, deny(agent), "anna", g.anna)); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock")
	}
	replayed, err := Load(ctx, g.j, mustCatalog(t, g), nil, g.config, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, c := range replayed.untold {
		want = append(want, c.State.Version)
	}
	if len(versions) != 8 || !slices.Equal(versions, want) {
		t.Fatalf("told %v\nwant %v", versions, want)
	}
}

func mustCatalog(t *testing.T, g rig) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Load(context.Background(), g.j)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
