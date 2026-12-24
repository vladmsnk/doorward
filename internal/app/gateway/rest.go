package gateway

import (
	"crypto/sha256"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// A request can outlive its connection. Before 2026-07-28 MCP takes a
// closed connection for no cancel, and an agent fetches the rest of an
// answer with a GET that names the last event it has. So a request that
// has no answer yet stays tracked, and such a GET belongs to it.

const (
	// waitsFor is how long a request without a connection stays tracked.
	waitsFor = time.Hour
	// maxWaiting and maxHeld bound those of one agent and person, or of
	// all servers in observe mode together. None is dropped for another in
	// enforce mode, or an agent could have a call of its own forgotten: its
	// new calls are refused.
	maxWaiting = 10000
	maxHeld    = 64 << 20
	// maxPast bounds the ended requests whose event ids are kept.
	maxPast     = 10000
	maxEventIDs = 100
)

// key stands for a string of any length that somebody else chose.
type key [16]byte

func keyOf(s string) key {
	sum := sha256.Sum256([]byte(s))
	return key(sum[:16])
}

// EventIDs are the last event ids an agent was given with an answer.
type EventIDs struct {
	mu  sync.Mutex
	ids []key
	// more were given than are kept.
	more bool
}

func (e *EventIDs) Add(id string) {
	k := keyOf(id)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ids = append(e.ids, k); len(e.ids) > maxEventIDs {
		e.ids, e.more = slices.Delete(e.ids, 0, 1), true
	}
}

func (e *EventIDs) Any() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.ids) > 0
}

func (e *EventIDs) has(id key) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Contains(e.ids, id)
}

func (e *EventIDs) forgot() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.more
}

// identityOf names an agent and the person it works for: many people may
// use one agent, and what one of them loses is no concern of the others.
func identityOf(a record.Actor) string { return a.Agent + "\x00" + a.Principal }

// place is where an answer was given. Event ids are unique in a session,
// or among one's requests to a server that has no sessions.
type place struct {
	server  string
	session key
	named   bool // a session
	who     key
}

func placeOf(server, session, who string) place {
	return place{server, keyOf(session), session != "", keyOf(who)}
}

func (p place) same(q place) bool {
	return p.server == q.server && p.session == q.session && (p.named || p.who == q.who)
}

// near: a tool server may not look at sessions.
func (p place) near(q place) bool { return p.same(q) || (p.server == q.server && p.who == q.who) }

// past is a request that ended or was stopped, by the ids of its events.
type past struct {
	place
	events *EventIDs
	at     time.Time
}

func remember(list []past, t *tracked, at time.Time) []past {
	list = append(list, past{t.place, t.events, at})
	return list[max(0, len(list)-maxPast):]
}

// restOf finds the requests whose answer a GET naming an event would
// carry on, or says that one of them was stopped. It is sure of what the
// session knows, as an event there is of one answer. Anything else may
// also be of a request that gave the event longer ago than is kept, and
// an event nobody knows may be of any request of the session, or of the
// same agent and person: neither is let through for an hour after such a
// request was stopped. It searches without the lock, which every decision
// and withdrawal needs.
func (r *running) restOf(at place, event string, now time.Time) (of []*tracked, sure, stopped bool) {
	r.mu.Lock()
	s := search{keyOf(event), slices.Collect(maps.Values(r.calls)), r.finished, r.stopped}
	r.mu.Unlock()
	of, ended, stopped := s.known(at.same)
	here := stopped || ended || len(of) > 0
	if !here {
		of, ended, stopped = s.known(at.near)
	}
	switch known := ended || len(of) > 0; {
	case stopped:
		return nil, true, true
	case !here:
		if slices.ContainsFunc(s.stopped, func(p past) bool {
			return at.near(p.place) && (!known || p.events.forgot()) && now.Sub(p.at) < waitsFor
		}) {
			return nil, false, true
		}
		return append(of, s.others(func(t *tracked) bool { return at.near(t.place) && (!known || t.events.forgot()) })...), false, false
	case !at.named:
		// Another client of the same person may have been given the same
		// event. Only an answer to the same request id could be mistaken.
		first := of
		of = append(of, s.others(func(t *tracked) bool {
			return at.same(t.place) && t.events.forgot() && (ended || t.id == first[0].id)
		})...)
	}
	return of, len(of) == 0 || (len(of) == 1 && !ended), false
}

// search looks for an event among the requests there are and were.
type search struct {
	event             key
	calls             []*tracked
	finished, stopped []past
}

func (s search) known(in func(place) bool) (of []*tracked, ended, stopped bool) {
	has := func(p past) bool { return in(p.place) && p.events.has(s.event) }
	of = slices.DeleteFunc(slices.Clone(s.calls), func(t *tracked) bool { return !in(t.place) || !t.events.has(s.event) })
	return of, slices.ContainsFunc(s.finished, has), slices.ContainsFunc(s.stopped, has)
}

// others are requests that do not have the event but may have had it.
func (s search) others(may func(*tracked) bool) []*tracked {
	return slices.DeleteFunc(slices.Clone(s.calls), func(t *tracked) bool { return !t.answers || t.events.has(s.event) || !may(t) })
}

// requestID names a request in its session.
type requestID struct {
	server      string
	session, id key
}

// claim takes a request's id for as long as it is tracked. False: it is
// taken. A cancel names nothing but the id, so of two requests with one id
// the tool server may stop the wrong one.
func (r *running) claim(t *tracked) bool {
	if !t.answers || !t.place.named {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ids[t.id] != nil {
		return false
	}
	r.ids[t.id] = t
	return true
}

func (r *running) release(t *tracked) {
	if r.ids[t.id] == t {
		delete(r.ids, t.id)
	}
}

// held is what a group of requests without a connection takes.
type held struct {
	n     int
	bytes int64
}

func (h held) full() bool { return h.n >= maxWaiting || h.bytes >= maxHeld }

// full reports whether an agent has left too many calls without waiting
// for their answers.
func (r *running) full(owner string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.waiting[owner].full() && now.Sub(r.swept) >= time.Second {
		r.swept = now
		r.expire(now)
	}
	return r.waiting[owner].full()
}

// done ends the connection of a request. One that goes on without stays
// tracked until its answer was fetched, it is stopped or its time is up;
// size is what it keeps in memory, 0 for one that ended. Of a protocol
// call nothing goes on that a withdrawal would have to end.
func (r *running) done(t *tracked, size int64, now time.Time) {
	for _, o := range t.rest {
		if _, live := o.conn.Progress(); !live {
			r.remove(o)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, o := range t.rest {
		o.fetching--
		o.left = now
	}
	if size == 0 || t.over || t.call.Tier == catalog.Protocol || (t.owner == "" && r.waiting[""].full()) {
		r.forget(t)
		return
	}
	t.waiting, t.left, t.size = true, now, size+int64(len(t.token))
	r.hold(t, 1)
}

func (r *running) hold(t *tracked, sign int) {
	h := r.waiting[t.owner]
	h.n, h.bytes = h.n+sign, h.bytes+int64(sign)*t.size
	if r.waiting[t.owner] = h; h.n == 0 {
		delete(r.waiting, t.owner)
	}
}

func (r *running) remove(t *tracked) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.forget(t)
}

func (r *running) forget(t *tracked) {
	r.release(t)
	if r.calls[t.attempt] != t {
		return
	}
	delete(r.calls, t.attempt)
	if t.waiting {
		r.hold(t, -1)
	}
	if !t.stopped && !t.lapsed && len(t.rest) == 0 && t.events.Any() {
		r.finished = remember(r.finished, t, t.left)
	}
}

// ended keeps the event ids of a stopped request, whose answer nobody may
// fetch any more.
func (r *running) ended(t *tracked, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = remember(r.stopped, t, now)
	t.over = true
	if t.waiting {
		r.forget(t)
	}
}

// expire gives up requests that wait for too long.
func (r *running) expire(now time.Time) {
	for _, t := range r.calls {
		if t.waiting && t.fetching == 0 && !t.stopped && now.Sub(t.left) >= waitsFor {
			t.lapsed = true
			r.forget(t)
		}
	}
}

// answers reports whether a request gets an answer of its own.
func answers(m message.Message) bool { return m.Kind == message.Request && m.ID != nil }
