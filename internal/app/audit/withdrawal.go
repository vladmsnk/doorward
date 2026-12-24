package audit

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Withdrawal is one act that took access away, and what it did to the
// requests running at that moment.
type Withdrawal struct {
	// Seq is the patch or signal record; for a token found revoked, which
	// has no record of its own, the first stop.
	Seq   int64
	Cause string
	// By is the signer's key id or the identity provider.
	By, What, Note string
	At             string
	Stopped        []Affected
	WouldStop      []Affected
	// WentOn: requests of the same agents or person that were running and
	// got their answer later. Unclear: those without a stop and without a
	// known end, for example because a stop still waits to be recorded.
	// Finished: those answered in the hour before. LetIn: those allowed
	// after it, by an instance that had not heard of it.
	WentOn, Unclear, Finished, LetIn []Affected

	source string
	// older are the rule set versions before a patch.
	older []string
	// found are the stops of a token found revoked, by their record.
	found map[int64]bool
	about map[string]bool
	// takes: made to take access away. Any patch may do so, for example
	// by turning enforce mode on, but only then is it a withdrawal.
	takes bool
}

type Affected struct {
	record.Decision
	Stop    *record.Stop
	Outcome *record.Outcome
}

// LastMS is how long after the withdrawal the last request was stopped.
func (w Withdrawal) LastMS() int64 {
	var last int64
	for _, s := range w.Stopped {
		last = max(last, s.Stop.MS)
	}
	return last
}

var ErrNotWithdrawal = errors.New("not a record of a withdrawal: name an accepted narrow patch, the revoke of a grant, a security event or a stop")

// Withdrawals lists those that stopped a request or would have, newest
// first.
func (a *Audit) Withdrawals(ctx context.Context) ([]Withdrawal, error) {
	all, stops, err := a.withdrawn(ctx)
	if err != nil {
		return nil, err
	}
	all = slices.DeleteFunc(all, func(w *Withdrawal) bool { return !slices.ContainsFunc(stops, w.caused) })
	if err := a.fill(ctx, all, stops, false); err != nil {
		return nil, err
	}
	out := make([]Withdrawal, 0, len(all))
	for _, w := range slices.Backward(all) {
		out = append(out, *w)
	}
	return out, nil
}

// Withdrawal reports the one that record seq belongs to, with what the
// same agents were doing. One that met no running request is reported too.
func (a *Audit) Withdrawal(ctx context.Context, seq int64) (Withdrawal, error) {
	all, stops, err := a.withdrawn(ctx)
	if err != nil {
		return Withdrawal{}, err
	}
	i := slices.IndexFunc(all, func(w *Withdrawal) bool {
		return w.Seq == seq || slices.ContainsFunc(stops, func(s *record.Stop) bool { return s.Seq == seq && w.caused(s) })
	})
	if i < 0 || (!all[i].takes && !slices.ContainsFunc(stops, all[i].caused)) {
		return Withdrawal{}, ErrNotWithdrawal
	}
	err = a.fill(ctx, all[i:i+1], stops, true)
	return *all[i], err
}

func (w *Withdrawal) caused(s *record.Stop) bool {
	return w.found[s.Seq] || (s.Cause == w.Cause && s.Source == w.source && s.Cause != record.CauseToken)
}

// withdrawn reads every patch and event that can withdraw access, and
// every stop, in journal order.
func (a *Audit) withdrawn(ctx context.Context) ([]*Withdrawal, []*record.Stop, error) {
	var all []*Withdrawal
	var stops []*record.Stop
	rules := map[string][]policy.Rule{}
	var versions []string
	err := a.j.Scan(ctx, 0, []string{record.KindPatch, record.KindSignal, record.KindStop}, func(line []byte) error {
		h, err := record.Decode(line)
		if err != nil {
			return err
		}
		switch h.Kind {
		case record.KindPatch:
			var r record.Patch
			if err := record.DecodeAs(line, &r); err != nil {
				return err
			}
			w := ofPatch(r, rules)
			versions = append(versions, r.RulesBefore)
			w.older = slices.Clip(versions)
			all = append(all, w)
		case record.KindSignal:
			var r record.Signal
			if err := record.DecodeAs(line, &r); err != nil {
				return err
			}
			all = append(all, ofSignal(r))
		case record.KindStop:
			var r record.Stop
			if err := record.DecodeAs(line, &r); err != nil {
				return err
			}
			stops = append(stops, &r)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	tokens, err := a.ofTokens(ctx, stops)
	all = append(all, tokens...)
	slices.SortFunc(all, func(a, b *Withdrawal) int { return cmp.Compare(a.Seq, b.Seq) })
	return all, stops, err
}

// ofTokens joins the stops of one person's requests found at one time.
func (a *Audit) ofTokens(ctx context.Context, stops []*record.Stop) ([]*Withdrawal, error) {
	whose := map[string]string{}
	for _, s := range stops {
		if s.Cause == record.CauseToken {
			whose[s.Attempt] = "attempt " + s.Attempt
		}
	}
	if len(whose) == 0 {
		return nil, nil
	}
	err := a.j.Scan(ctx, 0, []string{record.KindDecision}, func(line []byte) error {
		var d record.Decision
		if err := record.DecodeAs(line, &d); err != nil {
			return err
		}
		if _, ok := whose[d.Attempt]; ok {
			whose[d.Attempt] = cmp.Or(d.Actor.Principal, "agent "+d.Actor.Agent)
		}
		return nil
	})
	var all []*Withdrawal
	joined := map[[2]string]*Withdrawal{}
	for _, s := range stops {
		if s.Cause != record.CauseToken {
			continue
		}
		key := [2]string{s.Withdrawn, whose[s.Attempt]}
		w := joined[key]
		if w == nil {
			w = &Withdrawal{Seq: s.Seq, Cause: s.Cause, By: "the identity provider", What: "token no longer active", At: s.Withdrawn, found: map[int64]bool{}, about: map[string]bool{}}
			joined[key], all = w, append(all, w)
		}
		w.found[s.Seq] = true
	}
	return all, err
}

func ofPatch(r record.Patch, rules map[string][]policy.Rule) *Withdrawal {
	w := &Withdrawal{Seq: r.Seq, Cause: record.CausePatch, By: r.KID, What: r.Class + " patch " + r.Digest[:12], At: r.TS, source: r.Digest, about: map[string]bool{}}
	payload, err := patch.PayloadOf(r.JWS)
	if err != nil {
		return w
	}
	p, err := patch.Parse(payload)
	if err != nil {
		return w
	}
	w.Note, rules[r.Digest] = p.Note, p.Rules
	lost := p.Rules
	switch p.Class {
	case patch.Narrow:
	case patch.Revoke:
		lost, w.What = rules[p.Revoke], fmt.Sprintf("%s, of patch %.12s", w.What, p.Revoke)
	default:
		return w
	}
	for _, l := range lost {
		// Lifting a deny or a watch takes nothing away.
		if p.Class == patch.Revoke && l.Effect != policy.Allow {
			continue
		}
		w.takes, w.about[l.Agent] = true, true
	}
	return w
}

func ofSignal(r record.Signal) *Withdrawal {
	w := &Withdrawal{Seq: r.Seq, Cause: record.CauseEvent, By: r.Issuer, What: r.Event, At: r.TS, source: r.JTI, takes: true, about: map[string]bool{}}
	if r.Subject != "" {
		w.What += " of " + r.Subject
		w.about[r.Subject] = true
	}
	if r.Session != "" {
		w.What += " of session " + r.Session
	}
	if r.Before != "" {
		w.What += ", at the provider since " + r.Before
	}
	return w
}

// who names whose requests belong together: a patch is about an agent, an
// event or a token about the person behind it.
func (w *Withdrawal) who(d *record.Decision) string {
	if w.Cause != record.CausePatch && d.Actor.Principal != "" {
		return d.Actor.Principal
	}
	return d.Actor.Agent
}

// heardWithin is how long an instance may not know of an event or of a
// token found revoked by another (W-3).
const heardWithin = 5 * time.Second

// letIn reports whether a request was allowed after the withdrawal as if
// there had been none. After an event it may also have had a token that
// was issued later.
func (w *Withdrawal) letIn(d *record.Decision) bool {
	if d.TS <= w.At || d.Effect != policy.Allow {
		return false
	}
	if w.Cause == record.CausePatch {
		return slices.Contains(w.older, d.Rules)
	}
	at, err := time.Parse(record.TimeLayout, w.At)
	return err == nil && d.TS <= record.Time(at.Add(heardWithin))
}

// fill reads the decisions and outcomes behind the stops, and, for a
// report, the other requests of the same agents.
func (a *Audit) fill(ctx context.Context, all []*Withdrawal, stops []*record.Stop, report bool) error {
	wanted := map[string]*Affected{}
	stopped := map[string][]*record.Stop{}
	var from string
	for _, s := range stops {
		stopped[s.Attempt] = append(stopped[s.Attempt], s)
		if slices.ContainsFunc(all, func(w *Withdrawal) bool { return w.caused(s) }) {
			wanted[s.Attempt] = nil
		}
	}
	if report {
		at, err := time.Parse(record.TimeLayout, all[0].At)
		if err != nil {
			return err
		}
		from = record.Time(at.Add(-time.Hour))
	}
	var order []*Affected
	err := a.j.Scan(ctx, 0, []string{record.KindDecision, record.KindOutcome}, func(line []byte) error {
		h, err := record.Decode(line)
		if err != nil {
			return err
		}
		if h.Kind == record.KindOutcome {
			var o record.Outcome
			if err := record.DecodeAs(line, &o); err != nil {
				return err
			}
			if x := wanted[o.Attempt]; x != nil {
				x.Outcome = &o
			}
			return nil
		}
		x := &Affected{}
		if err := record.DecodeAs(line, &x.Decision); err != nil {
			return err
		}
		if _, ok := wanted[x.Attempt]; ok || (report && x.Forwarded && x.Tier != domcat.Protocol && x.Authenticated() && (x.TS <= all[0].At || all[0].letIn(&x.Decision))) {
			wanted[x.Attempt] = x
			order = append(order, x)
		}
		return nil
	})
	if err != nil {
		return err
	}
	// A stop whose decision was never written, because the journal was
	// unavailable, is still part of the report.
	for _, s := range stops {
		if x, ok := wanted[s.Attempt]; ok && x == nil {
			x = &Affected{Decision: record.Decision{Attempt: s.Attempt}}
			wanted[s.Attempt], order = x, append(order, x)
		}
	}
	for _, w := range all {
		for _, x := range order {
			w.add(*x, stopped[x.Attempt])
		}
	}
	if report {
		all[0].compare(order, stopped, from)
	}
	return nil
}

func (w *Withdrawal) add(x Affected, stops []*record.Stop) {
	for _, s := range stops {
		if !w.caused(s) {
			continue
		}
		x.Stop = s
		if name := w.who(&x.Decision); name != "" {
			w.about[name] = true
		}
		if s.Action == record.Stopped {
			w.Stopped = append(w.Stopped, x)
		} else {
			w.WouldStop = append(w.WouldStop, x)
		}
	}
}

// compare sorts what the same agents or person were doing at the time.
func (w *Withdrawal) compare(order []*Affected, stopped map[string][]*record.Stop, from string) {
	for _, x := range order {
		late := x.TS > w.At
		if (late && !w.letIn(&x.Decision)) || (!w.about[w.who(&x.Decision)] && !w.about[policy.Any]) {
			continue
		}
		mine := false
		for _, s := range stopped[x.Attempt] {
			mine = mine || w.caused(s)
			if s.Action == record.Stopped {
				x.Stop = s
			}
		}
		last := x.TS
		if x.Outcome != nil {
			last = x.Outcome.TS
		}
		switch {
		case mine || last < from:
		case late:
			w.LetIn = append(w.LetIn, *x)
		case x.Outcome == nil || x.Outcome.Status == record.StatusUnknown:
			w.Unclear = append(w.Unclear, *x)
		case last > w.At:
			w.WentOn = append(w.WentOn, *x)
		default:
			w.Finished = append(w.Finished, *x)
		}
	}
	slices.SortStableFunc(w.Finished, func(a, b Affected) int { return strings.Compare(a.Outcome.TS, b.Outcome.TS) })
}
