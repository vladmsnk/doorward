// Package audit builds what a person reads of the journal, the catalog,
// the rules and the proposals (spec/audit-ui.md).
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/rules"
	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type Audit struct {
	j     *journal.Journal
	cat   *catalog.Catalog
	rules *rules.Rules
	props rules.Proposals
	now   func() time.Time
	// running lists this instance's requests.
	running func() []gateway.Running
}

func New(j *journal.Journal, cat *catalog.Catalog, r *rules.Rules, props rules.Proposals, running func() []gateway.Running, now func() time.Time) *Audit {
	return &Audit{j: j, cat: cat, rules: r, props: props, running: running, now: now}
}

// Running is a request being forwarded and for how long.
type Running struct {
	gateway.Running
	For time.Duration
}

func (a *Audit) Running() []Running {
	var out []Running
	for _, r := range a.running() {
		out = append(out, Running{r, max(0, a.now().Sub(r.Started)).Round(time.Second)})
	}
	return out
}

type Call struct {
	record.Decision
	Outcome string
}

// Calls returns decisions, newest first, with their outcome, at most limit.
func (a *Audit) Calls(ctx context.Context, limit int) ([]Call, error) {
	var calls []Call
	index := map[string]int{}
	err := a.j.Scan(ctx, 0, []string{record.KindDecision, record.KindOutcome}, func(line []byte) error {
		h, err := record.Decode(line)
		if err != nil {
			return err
		}
		if h.Kind == record.KindOutcome {
			var o record.Outcome
			if err := record.DecodeAs(line, &o); err == nil {
				if i, ok := index[o.Attempt]; ok {
					calls[i].Outcome = o.Status
					if o.Answer != nil && o.Answer.Effect != record.AnswerPassed {
						calls[i].Outcome += ", answer " + strings.ReplaceAll(o.Answer.Effect, "_", " ")
					}
				}
			}
			return nil
		}
		var d record.Decision
		if err := record.DecodeAs(line, &d); err != nil {
			return err
		}
		index[d.Attempt] = len(calls)
		calls = append(calls, Call{Decision: d})
		return nil
	})
	slices.Reverse(calls)
	if len(calls) > limit {
		calls = calls[:limit]
	}
	return calls, err
}

type Usage struct {
	Agent, Server, Op string
	Calls, Denied     int
	Refused           int
	Objects           []string
	First, Last       string
}

// Overview counts calls per agent, server and operation.
func (a *Audit) Overview(ctx context.Context) ([]Usage, error) {
	byKey := map[string]*Usage{}
	err := a.j.Scan(ctx, 0, []string{record.KindDecision}, func(line []byte) error {
		var d record.Decision
		if err := record.DecodeAs(line, &d); err != nil {
			return err
		}
		if d.Tier == domcat.Protocol {
			return nil
		}
		k := d.Actor.Agent + "\x00" + d.Server + "\x00" + d.Op
		u := byKey[k]
		if u == nil {
			u = &Usage{Agent: d.Actor.Agent, Server: d.Server, Op: d.Op, First: d.TS}
			byKey[k] = u
		}
		u.Calls++
		u.Last = d.TS
		if d.Effect == policy.Deny {
			u.Denied++
		}
		if !d.Forwarded {
			u.Refused++
		}
		if d.Object != "" && !slices.Contains(u.Objects, d.Object) && len(u.Objects) < 20 {
			u.Objects = append(u.Objects, d.Object)
		}
		return nil
	})
	out := make([]Usage, 0, len(byKey))
	for _, u := range byKey {
		out = append(out, *u)
	}
	slices.SortFunc(out, func(x, y Usage) int {
		return strings.Compare(x.Agent+x.Server+x.Op, y.Agent+y.Server+y.Op)
	})
	return out, err
}

// Record returns one record, indented for reading, and its head.
func (a *Audit) Record(ctx context.Context, seq int64) (string, record.Head, error) {
	line, err := a.j.Get(ctx, seq)
	if err != nil {
		return "", record.Head{}, err
	}
	h, err := record.Decode(line)
	if err != nil {
		return "", h, err
	}
	var out bytes.Buffer
	_ = json.Indent(&out, line, "", "  ")
	return out.String(), h, nil
}

func (a *Audit) Verify(ctx context.Context) (int64, error) { return a.j.Verify(ctx) }

type Operation struct {
	Server, Op, Digest string
	Suggested          string
	Tier, Object       string
	Confirmed          bool
	Stale              bool
}

// Catalog lists each server's operations with their tier in force.
func (a *Audit) Catalog() []Operation {
	s := a.rules.Current()
	var out []Operation
	servers := a.cat.Servers()
	slices.Sort(servers)
	for _, server := range servers {
		for _, t := range a.cat.Tools(server) {
			conf := s.Confirmation(server, t.Name)
			known := domcat.InForce(&t, conf)
			out = append(out, Operation{Server: server, Op: t.Name, Digest: t.Digest[:12], Suggested: domcat.Suggest(t),
				Tier: known.TierOf(""), Object: known.Reads(), Confirmed: known != nil, Stale: conf != nil && conf.Digest != t.Digest})
		}
	}
	return out
}

type Rule struct {
	policy.Active
	Expired bool
}

// Rules lists every rule of the rule set, newest first, with expired ones
// marked.
func (a *Audit) Rules() (string, []Rule, map[string]string) {
	s := a.rules.Current()
	now := a.now()
	var out []Rule
	for i := len(s.Rules) - 1; i >= 0; i-- {
		r := s.Rules[i]
		out = append(out, Rule{Active: r, Expired: !r.Expires.IsZero() && !now.Before(r.Expires)})
	}
	return s.Version, out, s.Modes
}

type Pending struct {
	rules.Proposal
	Pretty  string
	Changes []patch.Change
	// Unknown: what the proposal would change could not be worked out,
	// which is not the same as nothing.
	Unknown bool
}

// Proposals lists proposals, newest first, with what each would change
// over the last week for those still pending.
func (a *Audit) Proposals(ctx context.Context) ([]Pending, error) {
	list, err := a.props.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []Pending
	for _, p := range list {
		var pretty bytes.Buffer
		_ = json.Indent(&pretty, p.Payload, "", "  ")
		item := Pending{Proposal: p, Pretty: pretty.String()}
		if p.Status == rules.StatusPending {
			changes, err := a.rules.Replay(ctx, p.Payload, a.now().Add(-7*24*time.Hour))
			item.Changes, item.Unknown = changes, err != nil
		}
		out = append(out, item)
	}
	return out, nil
}

func (a *Audit) Submit(ctx context.Context, jws string) (rules.Result, error) {
	return a.rules.Submit(ctx, strings.TrimSpace(jws))
}

// Export writes the journal.
func (a *Audit) Export(ctx context.Context, w io.Writer) error {
	return a.j.Export(ctx, w)
}
