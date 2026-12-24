package gateway

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Connection is one forwarded request, held by the adapter that forwards
// it. No method may wait for the agent.
type Connection interface {
	// Close cuts the connection to the tool server, after which nothing
	// more of the answer is passed on. False: the request had ended.
	Close() (Progress, bool)
	// Cancel tells the tool server to stop, if its MCP version needs
	// telling, and returns one of record's Cancel values.
	Cancel(ctx context.Context) string
	// Stopped is called last, once the stop is recorded or waits to be.
	Stopped(s Stopped)
	// Progress says how far a request that runs on has got.
	Progress() (Progress, bool)
}

// Progress is what doorward did with a request's connection and what the
// agent has of the answer, in record's Conn and Answer values.
type Progress struct {
	Connection string
	Answer     string
	Messages   int64
}

// Stopped is what the agent of a stopped request is told. Seq is 0 while
// the record cannot be written.
type Stopped struct {
	Why     string
	Attempt string
	Seq     int64
}

// WhyPatch tells an agent that a changed rule set ended its request.
const WhyPatch = "insufficient_authorization"

const cancelDeadline = time.Second

// tracked is a decided request: what judging it again needs.
type tracked struct {
	call    policy.Call
	attempt string
	started time.Time
	allowed bool
	// seen counts the rule changes known before the rule set was read.
	seen int64
	// seq is the decision record, 0 when none was written.
	seq     int64
	session string
	token   string
	claims  identity.Claims

	conn            Connection
	stopped, warned bool
}

// maxChanges bounds the rule changes kept for requests that were decided
// and are not tracked yet.
const maxChanges = 256

// running holds every request being forwarded and the last rule changes.
// One lock covers both, so a change and a request always meet: whichever
// comes second sees the other.
type running struct {
	mu      sync.Mutex
	calls   map[string]*tracked
	changes []policy.Change
	seen    int64
	// stopped holds the last sessions that had a stop.
	stopped map[string]bool
	order   []string
}

func (r *running) hadStop(session string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopped[session]
}

func (r *running) mark() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen
}

// add tracks a request and returns the changes made since it was decided.
func (r *running) add(t *tracked) []policy.Change {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls[t.attempt] = t
	missed := min(r.seen-t.seen, int64(len(r.changes)))
	return r.changes[int64(len(r.changes))-missed:]
}

func (r *running) remove(attempt string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.calls, attempt)
}

// changed keeps new rule changes and returns the requests running now.
func (r *running) changed(cs []policy.Change) []*tracked {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen += int64(len(cs))
	kept := append(append([]policy.Change{}, r.changes...), cs...)
	r.changes = kept[max(0, len(kept)-maxChanges):]
	return r.list()
}

// byToken groups the running requests by their token.
func (r *running) byToken() map[string][]*tracked {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string][]*tracked{}
	for _, t := range r.calls {
		out[t.token] = append(out[t.token], t)
	}
	return out
}

func (r *running) list() []*tracked {
	out := make([]*tracked, 0, len(r.calls))
	for _, t := range r.calls {
		out = append(out, t)
	}
	return out
}

// once reports whether this is the first stop of a request, or its first
// finding in observe mode. A request that would have been stopped can
// still be stopped later.
func (r *running) once(t *tracked, stop bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t.stopped || (!stop && t.warned) {
		return false
	}
	if stop {
		t.stopped = true
		if !r.stopped[t.session] {
			r.stopped[t.session] = true
			r.order = append(r.order, t.session)
		}
		if len(r.order) > maxSessions {
			delete(r.stopped, r.order[0])
			r.order = r.order[1:]
		}
	} else {
		t.warned = true
	}
	return true
}

// Track adds a decided request before it is forwarded and decides it
// again if anything changed since. The adapter must call Done when the
// request ends, and must not forward once Close was called.
func (g *Gateway) Track(v Verdict, c Connection) {
	t := v.tracked
	t.conn = c
	if missed := g.running.add(&t); len(missed) > 0 {
		g.recheck([]*tracked{&t}, missed)
	}
}

// RulesChanged decides every running request again. The changes are in
// the order they were accepted. It does not wait for the stops.
func (g *Gateway) RulesChanged(changes []policy.Change) {
	g.recheck(g.running.changed(changes), changes)
}

func (g *Gateway) recheck(calls []*tracked, changes []policy.Change) {
	now := g.now()
	for _, t := range calls {
		if t.allowed {
			g.judge(t, changes, now)
		}
	}
}

// judge stops a request that the newest rule set denies. The cause is the
// first change since which it was denied without a break.
func (g *Gateway) judge(t *tracked, changes []policy.Change, now time.Time) {
	withdrawn := func(i int) (policy.Decision, bool, bool) {
		d, stop := policy.Withdrawn(t.call, g.stateFor(t.call.Server, changes[i].State), t.started, now)
		return d, stop, stop || d.Effect == policy.Deny
	}
	last := len(changes) - 1
	d, stop, denied := withdrawn(last)
	if !denied {
		return
	}
	cause := changes[last]
	for i := last - 1; i >= 0; i-- {
		earlier, stopped, was := withdrawn(i)
		if !was || stopped != stop {
			break
		}
		d, cause = earlier, changes[i]
	}
	g.stop(t, stop, WhyPatch, record.Stop{Cause: record.CausePatch, Source: cause.Patch, Rules: cause.State.Version, Rule: d.Rule, Reason: d.Reason}, cause.At)
}

// stop closes the connection and leaves the rest to a goroutine of the
// request's own, so that no request waits for another's tool server,
// agent or record. In observe mode it only records.
func (g *Gateway) stop(t *tracked, enforced bool, why string, rec record.Stop, withdrawn time.Time) {
	if !g.running.once(t, enforced) {
		return
	}
	var p Progress
	var live bool
	if enforced {
		p, live = t.conn.Close()
	} else {
		p, live = t.conn.Progress()
	}
	if !live {
		return
	}
	at := g.now()
	rec.Attempt, rec.Action, rec.Cancel = t.attempt, record.WouldStop, record.CancelNotNeeded
	rec.Connection, rec.Answer, rec.Messages = p.Connection, p.Answer, p.Messages
	rec.Withdrawn, rec.At = record.Time(withdrawn), record.Time(at)
	rec.MS = max(0, at.Truncate(time.Millisecond).Sub(withdrawn.Truncate(time.Millisecond)).Milliseconds())
	go func() {
		if enforced {
			rec.Action = record.Stopped
			ctx, cancel := context.WithTimeout(context.Background(), cancelDeadline)
			rec.Cancel = t.conn.Cancel(ctx)
			cancel()
		}
		seq := g.recordStop(&rec, t.seq)
		if enforced {
			t.conn.Stopped(Stopped{Why: why, Attempt: t.attempt, Seq: seq})
		}
	}()
}

// stateFor gives the rule set as it applies to a server: one that is
// always enforced is in enforce mode whatever the rule set says.
func (g *Gateway) stateFor(server string, s *policy.State) *policy.State {
	if !g.enforced[server] || s.Mode(server) == policy.Enforce {
		return s
	}
	forced := *s
	forced.Modes = maps.Clone(s.Modes)
	forced.Modes[server] = policy.Enforce
	return &forced
}

// unwritten is a stop record the journal did not take. after is the
// request's decision: the stop lies behind it.
type unwritten struct {
	rec   *record.Stop
	after int64
}

// recordStop appends a stop record and returns its number. When that
// fails it keeps the record for Flush and returns 0 (F-14). Stops are
// written one at a time: a thousand at once would hold every connection
// to the journal, and calls that are allowed would be refused for it.
func (g *Gateway) recordStop(rec *record.Stop, after int64) int64 {
	if g.Unwritten() == 0 {
		g.stopMu.Lock()
		defer g.stopMu.Unlock()
	}
	// While records wait, later ones wait behind them.
	if g.Unwritten() == 0 && g.append(context.Background(), rec) == nil {
		return rec.Seq
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.unwritten = append(g.unwritten, unwritten{rec, after})
	return 0
}

// Unwritten returns how many stop records wait for the journal.
func (g *Gateway) Unwritten() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.unwritten)
}

// Flush writes the stop records that wait, in order. An append that
// failed may have reached the journal all the same, so each is written
// only after every stop record there was read.
func (g *Gateway) Flush(ctx context.Context) error {
	g.stopMu.Lock()
	defer g.stopMu.Unlock()
	g.mu.Lock()
	waiting := slices.Clone(g.unwritten)
	g.mu.Unlock()
	if len(waiting) == 0 {
		return nil
	}
	if err := g.flushGap(ctx); err != nil {
		return err
	}
	last := waiting[0].after
	for _, u := range waiting {
		last = min(last, u.after)
	}
	written := map[string]bool{}
	kinds := []string{record.KindStop}
	for _, u := range waiting {
		key := u.rec.Attempt + u.rec.Action
		for {
			err := g.j.Scan(ctx, last, kinds, func(line []byte) error {
				var s record.Stop
				if err := record.DecodeAs(line, &s); err != nil {
					return err
				}
				last, written[s.Attempt+s.Action] = s.Seq, true
				return nil
			})
			if err == nil && !written[key] {
				err = g.j.AppendUnless(ctx, kinds, last, u.rec)
			}
			if errors.Is(err, journal.ErrConflict) {
				continue
			}
			if err != nil {
				return err
			}
			break
		}
		g.mu.Lock()
		g.unwritten = g.unwritten[1:]
		g.mu.Unlock()
	}
	return nil
}
