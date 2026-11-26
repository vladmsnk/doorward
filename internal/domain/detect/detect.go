// Package detect holds the guardian's detectors (spec/guardian.md): pure
// functions from recorded decisions to proposed narrowing patches. They
// decide no call; a proposal still goes through the checker and a
// person's signature.
package detect

import (
	"fmt"
	"slices"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

const (
	Burst    = "burst"
	Probing  = "probing"
	Critical = "critical"
)

type Config struct {
	BurstCount  int
	BurstWindow time.Duration
	BurstRatio  float64
	ProbeCount  int
	TTL         time.Duration
}

func Defaults() Config {
	return Config{BurstCount: 30, BurstWindow: 5 * time.Minute, BurstRatio: 10, ProbeCount: 5, TTL: time.Hour}
}

const maxEvidence = 50

type Finding struct {
	Kind     string
	Agent    string
	Server   string
	Op       string
	Count    int
	Baseline float64
	Evidence []int64
	Patch    patch.Patch
}

// Key identifies what a finding would deny, to avoid proposing it twice.
func (f Finding) Key() string { return f.Agent + "\x00" + f.Server + "\x00" + f.Op }

// Attributable reports whether a record's agent may be acted on: a call
// refused for its token names whatever agent the token claimed (T-7).
func Attributable(d record.Decision) bool {
	return d.Reason != "unauthenticated" && d.Actor.Grade != "unknown"
}

type entry struct {
	d  record.Decision
	at time.Time
}

// Find runs every detector over recs at now. covered says whether a
// proposal with this key is pending already.
func Find(recs []record.Decision, s *policy.State, now time.Time, c Config, covered func(key string) bool) []Finding {
	var es []entry
	for _, d := range recs {
		at, err := time.Parse("2006-01-02T15:04:05.000Z", d.TS)
		if err != nil || d.Tier == catalog.Protocol || !d.Readable || d.Actor.Agent == "" || !Attributable(d) {
			continue
		}
		es = append(es, entry{d, at})
	}
	var out []Finding
	add := func(f Finding) {
		if covered != nil && covered(f.Key()) {
			return
		}
		if deniedAlready(s, f, now) {
			return
		}
		for _, g := range out {
			if g.Key() == f.Key() {
				return
			}
		}
		f.Patch = proposal(f, es, now, c)
		out = append(out, f)
	}
	for _, f := range bursts(es, now, c) {
		add(f)
	}
	for _, f := range probing(es, s, now, c) {
		add(f)
	}
	for _, f := range criticals(es, now, c) {
		add(f)
	}
	return out
}

type group struct{ agent, server, op string }

func bursts(es []entry, now time.Time, c Config) []Finding {
	recent := map[group][]int64{}
	before := map[group]int{}
	dayStart := now.Add(-24*time.Hour - c.BurstWindow)
	windowStart := now.Add(-c.BurstWindow)
	for _, e := range es {
		g := group{e.d.Actor.Agent, e.d.Server, e.d.Op}
		switch {
		case !e.at.Before(windowStart) && !e.at.After(now):
			recent[g] = append(recent[g], e.d.Seq)
		case !e.at.Before(dayStart) && e.at.Before(windowStart):
			before[g]++
		}
	}
	windows := float64(24*time.Hour) / float64(c.BurstWindow)
	var out []Finding
	for g, seqs := range recent {
		avg := float64(before[g]) / windows
		if len(seqs) > c.BurstCount && float64(len(seqs)) > c.BurstRatio*avg {
			out = append(out, Finding{Kind: Burst, Agent: g.agent, Server: g.server, Op: g.op, Count: len(seqs), Baseline: avg, Evidence: last(seqs)})
		}
	}
	sortFindings(out)
	return out
}

func hasGrant(s *policy.State, agent, server string, now time.Time) bool {
	for _, a := range s.Rules {
		if a.Rule.Effect == policy.Allow && (a.Rule.Agent == agent || a.Rule.Agent == policy.Any) && a.Rule.Server == server &&
			(a.Expires.IsZero() || now.Before(a.Expires)) {
			return true
		}
	}
	return false
}

func probing(es []entry, s *policy.State, now time.Time, c Config) []Finding {
	denied := map[group][]int64{}
	start := now.Add(-c.BurstWindow)
	for _, e := range es {
		if e.d.Effect != policy.Deny || e.at.Before(start) || e.at.After(now) {
			continue
		}
		g := group{e.d.Actor.Agent, e.d.Server, policy.Any}
		denied[g] = append(denied[g], e.d.Seq)
	}
	var out []Finding
	for g, seqs := range denied {
		if len(seqs) >= c.ProbeCount && hasGrant(s, g.agent, g.server, now) {
			out = append(out, Finding{Kind: Probing, Agent: g.agent, Server: g.server, Op: policy.Any, Count: len(seqs), Evidence: last(seqs)})
		}
	}
	sortFindings(out)
	return out
}

func criticals(es []entry, now time.Time, c Config) []Finding {
	byGroup := map[group][]int64{}
	start := now.Add(-c.BurstWindow)
	for _, e := range es {
		if e.d.Tier == catalog.Critical && e.d.Effect == policy.Deny && !e.at.Before(start) && !e.at.After(now) {
			g := group{e.d.Actor.Agent, e.d.Server, e.d.Op}
			byGroup[g] = append(byGroup[g], e.d.Seq)
		}
	}
	var out []Finding
	for g, seqs := range byGroup {
		out = append(out, Finding{Kind: Critical, Agent: g.agent, Server: g.server, Op: g.op, Count: len(seqs), Evidence: last(seqs)})
	}
	sortFindings(out)
	return out
}

func last(seqs []int64) []int64 {
	if len(seqs) > maxEvidence {
		seqs = seqs[len(seqs)-maxEvidence:]
	}
	return slices.Clone(seqs)
}

func sortFindings(fs []Finding) {
	slices.SortFunc(fs, func(a, b Finding) int {
		if a.Key() < b.Key() {
			return -1
		}
		if a.Key() > b.Key() {
			return 1
		}
		return 0
	})
}

func deniedAlready(s *policy.State, f Finding, now time.Time) bool {
	for _, a := range s.Rules {
		r := a.Rule
		if r.Effect != policy.Deny || (!a.Expires.IsZero() && !now.Before(a.Expires)) || len(r.Objects) > 0 {
			continue
		}
		if (r.Agent == f.Agent || r.Agent == policy.Any) && r.Server == f.Server && (slices.Contains(r.Ops, policy.Any) || slices.Contains(r.Ops, f.Op)) {
			return true
		}
	}
	return false
}

func proposal(f Finding, es []entry, now time.Time, c Config) patch.Patch {
	p := patch.Patch{
		Type: patch.Type, Class: patch.Narrow, Issued: now.UTC().Format(time.RFC3339), Expires: now.Add(c.TTL).UTC().Format(time.RFC3339),
		Rules:    []policy.Rule{{Agent: f.Agent, Server: f.Server, Ops: []string{f.Op}, Effect: policy.Deny}},
		Evidence: f.Evidence,
		Note:     note(f, c),
	}
	test := &patch.SelfTest{}
	if f.Op != policy.Any {
		test.Deny = []patch.Call{{Agent: f.Agent, Server: f.Server, Op: f.Op}}
		if other := usual(es, f); other != "" {
			test.Allow = []patch.Call{{Agent: f.Agent, Server: f.Server, Op: other}}
		}
	} else {
		test.Deny = []patch.Call{{Agent: f.Agent, Server: f.Server, Op: probedOp(es, f)}}
	}
	p.SelfTest = test
	return p
}

// usual is the agent's most frequent other operation on the server that
// was allowed, which the patch must leave allowed.
func usual(es []entry, f Finding) string {
	count := map[string]int{}
	for _, e := range es {
		if e.d.Actor.Agent == f.Agent && e.d.Server == f.Server && e.d.Op != f.Op && e.d.Effect == policy.Allow && e.d.Object == "" {
			count[e.d.Op]++
		}
	}
	best, n := "", 0
	for op, c := range count {
		if c > n || (c == n && op < best) {
			best, n = op, c
		}
	}
	return best
}

func probedOp(es []entry, f Finding) string {
	for i := len(es) - 1; i >= 0; i-- {
		if slices.Contains(f.Evidence, es[i].d.Seq) {
			return es[i].d.Op
		}
	}
	return "unknown"
}

func note(f Finding, c Config) string {
	switch f.Kind {
	case Burst:
		return fmt.Sprintf("burst: %d calls of %s within %s; on average %.1f in such a window over the day before", f.Count, f.Op, c.BurstWindow, f.Baseline)
	case Probing:
		return fmt.Sprintf("probing: %s on %s within %s by an agent that holds a grant there", calls(f.Count, "denied call"), f.Server, c.BurstWindow)
	}
	return fmt.Sprintf("critical: %s of the critical operation %s", calls(f.Count, "denied call"), f.Op)
}

func calls(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
