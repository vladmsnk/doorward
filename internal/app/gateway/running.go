package gateway

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/app/journal"
	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Connection is one forwarded request, held by the adapter that forwards
// it, until its answer ended. No method may wait for the agent.
type Connection interface {
	// Close cuts the connections to the tool server that carry the answer,
	// after which nothing more of it is passed on. False: the request had
	// ended.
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
	// Waiting: no connection carries the answer now.
	Waiting bool
}

// Stopped is what the agent of a stopped request is told. Seq is 0 while
// the record is not written, which the agent does not wait for long.
type Stopped struct {
	Why     string
	Attempt string
	Seq     int64
}

// WhyRevoked is what a stopped agent is told: more rights or a new token
// from the same grant will not help.
const WhyRevoked = "revoked"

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
	seq    int64
	place  place
	id     requestID
	actor  record.Actor
	token  string
	claims identity.Claims
	// answers: it gets an answer of its own, some of whose events the
	// agent has.
	answers bool
	events  *EventIDs
	// described is what is known of the things its answer holds.
	described []domcat.Answer
	// history is where the model's check keeps its answer, empty for not.
	history string
	// rest are the requests whose answer this one may carry on.
	rest []*tracked

	conn            Connection
	stopped, warned bool
	// waiting: its connection ended at left without its answer. fetching
	// counts the requests that carry it on. lapsed: it waited too long.
	// over: its connection was closed by a stop.
	waiting, lapsed, over bool
	left                  time.Time
	fetching              int
	// owner is the agent and person whose bounds a request without a
	// connection counts towards, empty in observe mode; size is what it takes.
	owner string
	size  int64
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
	// stopped and finished are the last requests that ended so. Of the
	// finished only those that gave event ids.
	stopped, finished []past
	// ids are the ids in use, waiting is what goes on without a
	// connection by owner, swept is when it was last looked through.
	ids     map[requestID]*tracked
	waiting map[string]held
	swept   time.Time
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
	for _, o := range t.rest {
		o.fetching++
	}
	missed := min(r.seen-t.seen, int64(len(r.changes)))
	return r.changes[int64(len(r.changes))-missed:]
}

// changed keeps new rule changes and returns the requests running now.
func (r *running) changed(cs []policy.Change, now time.Time) []*tracked {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen += int64(len(cs))
	kept := append(append([]policy.Change{}, r.changes...), cs...)
	r.changes = kept[max(0, len(kept)-maxChanges):]
	return r.list(now)
}

// byToken groups the running requests by their token.
func (r *running) byToken(now time.Time) map[string][]*tracked {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string][]*tracked{}
	for _, t := range r.list(now) {
		out[t.token] = append(out[t.token], t)
	}
	return out
}

func (r *running) all(now time.Time) []*tracked {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.list(now)
}

// list is oldest first: a request comes before those that carry on its
// answer.
func (r *running) list(now time.Time) []*tracked {
	r.expire(now)
	out := slices.Collect(maps.Values(r.calls))
	slices.SortFunc(out, func(a, b *tracked) int { return a.started.Compare(b.started) })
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
	} else {
		t.warned = true
	}
	return true
}

// Running is one request that has no whole answer yet.
type Running struct {
	Seq      int64
	Actor    record.Actor
	Server   string
	Op       string
	Object   string
	Started  time.Time
	Messages int64
	// Answering: the answer has begun. Waiting: no connection is open.
	Answering, Waiting bool
}

// Running lists the requests this instance has forwarded and not answered
// yet, oldest first.
func (g *Gateway) Running() []Running {
	var out []Running
	for _, t := range g.running.all(g.now()) {
		p, live := t.conn.Progress()
		if !live {
			continue
		}
		out = append(out, Running{Seq: t.seq, Actor: t.actor, Server: t.call.Server, Op: t.call.Op, Object: t.call.Object,
			Started: t.started, Messages: p.Messages, Answering: p.Answer != record.AnswerNone, Waiting: p.Waiting})
	}
	return out
}

// Track adds a decided request before it is forwarded and decides it
// again if anything changed since. The adapter must call Done when the
// request ends, and must not forward once Close was called.
func (g *Gateway) Track(v Verdict, c Connection) {
	t := v.tracked
	t.conn = c
	if missed := g.running.add(t); len(missed) > 0 {
		g.recheck([]*tracked{t}, missed)
	}
	if g.provider != nil {
		if w, ok := g.provider.Covered(t.claims); ok {
			g.stopForToken(t, w)
		}
	}
}

// RulesChanged decides every running request again. The changes are in
// the order they were accepted. It does not wait for the stops.
func (g *Gateway) RulesChanged(changes []policy.Change) {
	calls := g.running.changed(changes, g.now())
	g.recheck(calls, changes)
	if g.provider == nil {
		return
	}
	// A server that only observed when an event came may enforce now.
	for _, t := range calls {
		if w, ok := g.provider.Covered(t.claims); ok {
			g.stopForToken(t, w)
		}
	}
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
	// Newer rules, whose news is still to come, may have given it back.
	if newest, still := policy.Withdrawn(t.call, g.stateFor(t.call.Server, g.rules.Current()), t.started, now); still != stop || newest.Effect != policy.Deny {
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
	g.stop(t, stop, record.Stop{Cause: record.CausePatch, Source: cause.Patch, Rules: cause.State.Version, Rule: d.Rule, Reason: d.Reason}, cause.At, nil)
}

// stop closes the connection and leaves the rest to a goroutine of the
// request's own, so that no request waits for another's tool server,
// agent or record. In observe mode it only records, and never before
// the cause is recorded, which ready tells unless it is nil.
func (g *Gateway) stop(t *tracked, enforced bool, rec record.Stop, withdrawn time.Time, ready <-chan struct{}) {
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
	if enforced {
		g.running.ended(t, g.now())
	}
	at := g.now()
	rec.Attempt, rec.Action, rec.Cancel = t.attempt, record.WouldStop, record.CancelNotNeeded
	rec.Connection, rec.Answer, rec.Messages = p.Connection, p.Answer, p.Messages
	rec.Withdrawn, rec.At = record.Time(withdrawn), record.Time(at)
	rec.MS = max(0, at.Truncate(time.Millisecond).Sub(withdrawn.Truncate(time.Millisecond)).Milliseconds())
	g.stopping.Go(func() {
		if enforced {
			rec.Action = record.Stopped
			ctx, cancel := context.WithTimeout(context.Background(), cancelDeadline)
			rec.Cancel = t.conn.Cancel(ctx)
			cancel()
		}
		written := make(chan int64, 1)
		g.stopping.Go(func() {
			if ready != nil {
				<-ready
			}
			written <- g.recordStop(&rec, t.seq)
		})
		if enforced {
			told := Stopped{Why: WhyRevoked, Attempt: t.attempt}
			select {
			case told.Seq = <-written:
			case <-time.After(appendDeadline):
			}
			t.conn.Stopped(told)
		}
	})
}

// Settle waits until every stop made so far is recorded or waits for
// Flush, and reports false if ctx ended first. A process must call it
// before it ends, or a stop may leave no record.
func (g *Gateway) Settle(ctx context.Context) bool {
	done := make(chan struct{})
	go func() {
		g.stopping.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	}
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

// unwritten is a stop or signal record the journal did not take. after
// is a record it lies behind.
type unwritten struct {
	rec   record.Record
	after int64
}

// onceKinds are the records written once however often that is tried.
var onceKinds = []string{record.KindStop, record.KindSignal}

func onceKey(r record.Record) string {
	switch r := r.(type) {
	case *record.Stop:
		return r.Attempt + r.Action
	case *record.Signal:
		return "signal " + r.JTI
	}
	return ""
}

// recordStop appends a stop record and returns its number. When that
// fails it keeps the record for Flush and returns 0 (F-14). Stops are
// written one at a time: a thousand at once would hold every connection
// to the journal, and calls that are allowed would be refused for it.
func (g *Gateway) recordStop(rec *record.Stop, after int64) int64 {
	if !g.inTurn(rec, after, func() error { return g.append(context.Background(), g.stops, rec) }) {
		return 0
	}
	return rec.Seq
}

// inTurn writes a record, or keeps it for Flush when that fails or
// others wait already, and reports whether it is written.
func (g *Gateway) inTurn(rec record.Record, after int64, write func() error) bool {
	if g.Unwritten() == 0 {
		g.stopMu.Lock()
		defer g.stopMu.Unlock()
	}
	// While records wait, later ones wait behind them.
	if g.Unwritten() == 0 && write() == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.unwritten = append(g.unwritten, unwritten{rec, after})
	return false
}

// Unwritten returns how many stop and signal records wait for the journal.
func (g *Gateway) Unwritten() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.unwritten)
}

// Flush writes the records that wait, in order. An append that failed may
// have reached the journal all the same, so each is written only after
// every such record there was read.
func (g *Gateway) Flush(ctx context.Context) error {
	g.stopMu.Lock()
	defer g.stopMu.Unlock()
	g.mu.Lock()
	waiting := slices.Clone(g.unwritten)
	g.mu.Unlock()
	if len(waiting) == 0 {
		return nil
	}
	if err := g.flushGap(ctx, g.stops); err != nil {
		return err
	}
	from := waiting[0].after
	for _, u := range waiting {
		from = min(from, u.after)
	}
	// What was read stays known until all are written: in a long journal
	// one try may not be enough.
	if g.known == nil || from < g.known.from {
		g.known = &onceWritten{from: from, last: from, keys: map[string]bool{}}
	}
	for _, u := range waiting {
		if err := g.writeOnce(ctx, u.rec, g.known); err != nil {
			return err
		}
		g.mu.Lock()
		g.unwritten = g.unwritten[1:]
		g.mu.Unlock()
	}
	g.known = nil
	return nil
}

// onceWritten is what the journal holds of onceKinds between two records.
type onceWritten struct {
	from, last int64
	keys       map[string]bool
}

func (w *onceWritten) read(line []byte) error {
	h, err := record.Decode(line)
	if err != nil {
		return err
	}
	var r record.Record = &record.Stop{}
	if h.Kind == record.KindSignal {
		r = &record.Signal{}
	}
	if err := record.DecodeAs(line, r); err != nil {
		return err
	}
	w.last, w.keys[onceKey(r)] = h.Seq, true
	return nil
}

// writeOnce appends a record unless the journal has it.
func (g *Gateway) writeOnce(ctx context.Context, r record.Record, known *onceWritten) error {
	for {
		err := g.stops.Scan(ctx, known.last, onceKinds, known.read)
		if err == nil && !known.keys[onceKey(r)] {
			err = g.stops.AppendUnless(ctx, onceKinds, known.last, r)
		}
		if !errors.Is(err, journal.ErrConflict) {
			return err
		}
	}
}
