// Package guardian reads decisions through doorward's own tool server,
// runs the detectors and proposes narrowing patches (spec/guardian.md).
// It decides no call; every proposal goes through the checker, and a
// person signs it unless the operator let the guardian key sign narrow
// patches.
package guardian

import (
	"context"
	"slices"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/detect"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type Result struct {
	Status   string   `json:"status"`
	Digest   string   `json:"digest"`
	Problems []string `json:"problems"`
}

// Tools are the doorward tool server's tools, called through the gateway.
type Tools interface {
	// Recent returns decisions after a seq; more says a page limit stopped
	// it. Each call is itself recorded, so reading never runs dry: the
	// guardian stops at the first page that is not full.
	Recent(ctx context.Context, after int64) (recs []record.Decision, last int64, more bool, err error)
	Active(ctx context.Context) (*policy.State, error)
	// Pending returns the proposals waiting for a signature.
	Pending(ctx context.Context) ([]patch.Patch, error)
	Propose(ctx context.Context, payload []byte, jws string) (Result, error)
}

// Explainer writes a plain-words note about a finding. Its answer only
// ever becomes the patch's note (R-3).
type Explainer interface {
	Explain(ctx context.Context, f detect.Finding) (string, error)
}

// Signer signs with the guardian key, when one is configured.
type Signer interface {
	Sign(payload []byte) string
}

const window = 25 * time.Hour

type Guardian struct {
	tools    Tools
	explain  Explainer
	signer   Signer
	cfg      detect.Config
	now      func() time.Time
	lastSeq  int64
	recs     []record.Decision
	proposed map[string]time.Time
}

func New(tools Tools, explain Explainer, signer Signer, cfg detect.Config, now func() time.Time) *Guardian {
	return &Guardian{tools: tools, explain: explain, signer: signer, cfg: cfg, now: now, proposed: map[string]time.Time{}}
}

type Outcome struct {
	Finding detect.Finding
	Result  Result
}

// Once reads the decisions recorded since the last run, keeps a day of
// them, and proposes a patch for each new finding.
func (g *Guardian) Once(ctx context.Context) ([]Outcome, error) {
	for {
		recs, last, more, err := g.tools.Recent(ctx, g.lastSeq)
		if err != nil {
			return nil, err
		}
		g.recs = append(g.recs, recs...)
		g.lastSeq = max(g.lastSeq, last)
		if !more {
			break
		}
	}
	now := g.now()
	cutoff := record.Time(now.Add(-window))
	g.recs = slices.DeleteFunc(g.recs, func(d record.Decision) bool { return d.TS < cutoff })
	for k, at := range g.proposed {
		if now.Sub(at) > g.cfg.TTL {
			delete(g.proposed, k)
		}
	}
	state, err := g.tools.Active(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := g.tools.Pending(ctx)
	if err != nil {
		return nil, err
	}
	covered := map[string]bool{}
	for _, p := range pending {
		for _, r := range p.Rules {
			for _, op := range r.Ops {
				covered[r.Agent+"\x00"+r.Server+"\x00"+op] = true
			}
		}
	}
	findings := detect.Find(g.recs, state, now, g.cfg, func(k string) bool {
		_, ok := g.proposed[k]
		return ok || covered[k]
	})
	var out []Outcome
	for _, f := range findings {
		res, err := g.propose(ctx, f)
		if err != nil {
			return out, err
		}
		g.proposed[f.Key()] = now
		out = append(out, Outcome{Finding: f, Result: res})
	}
	return out, nil
}

func (g *Guardian) propose(ctx context.Context, f detect.Finding) (Result, error) {
	p := f.Patch
	if g.explain != nil {
		if text, err := g.explain.Explain(ctx, f); err == nil && text != "" {
			p.Note = truncate(p.Note+"\n"+text, 2000)
		}
	}
	payload, err := canonical.Marshal(p)
	if err != nil {
		return Result{}, err
	}
	if g.signer != nil {
		res, err := g.tools.Propose(ctx, nil, g.signer.Sign(payload))
		if err != nil || res.Status != "refused" || !slices.Equal(res.Problems, []string{patch.CodeClassNotAllowed}) {
			return res, err
		}
	}
	return g.tools.Propose(ctx, payload, "")
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
