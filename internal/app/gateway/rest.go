package gateway

import (
	"slices"
	"sync"
	"time"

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
	// maxWaiting bounds them; the one left longest goes first.
	maxWaiting = 10000
	// maxPast bounds the ended requests whose event ids are kept.
	maxPast     = 10000
	maxEventIDs = 100
)

// EventIDs are the last event ids an agent was given with an answer.
type EventIDs struct {
	mu  sync.Mutex
	ids []string
}

// eventKey keeps a long id from taking room.
func eventKey(id string) string {
	if len(id) <= 64 {
		return id
	}
	return record.HashOf([]byte(id))
}

func (e *EventIDs) Add(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ids = append(e.ids, eventKey(id)); len(e.ids) > maxEventIDs {
		e.ids = slices.Delete(e.ids, 0, 1)
	}
}

func (e *EventIDs) Any() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.ids) > 0
}

func (e *EventIDs) has(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Contains(e.ids, eventKey(id))
}

// place is where an answer was given. Event ids are unique in a session,
// or among an agent's requests to a server that has no sessions.
type place struct{ server, session, agent string }

func (p place) same(q place) bool {
	return p.server == q.server && p.session == q.session && (p.session != "" || p.agent == q.agent)
}

func (p place) sameAgent(q place) bool { return p.server == q.server && p.agent == q.agent }

// past is a request that ended or was stopped, by the ids of its events.
type past struct {
	place
	events *EventIDs
}

func remember(list []past, t *tracked) []past {
	list = append(list, past{t.place, t.events})
	return list[max(0, len(list)-maxPast):]
}

// restOf finds the requests whose answer a GET naming an event would
// carry on, or says that one of them was stopped. An id that was given to
// nobody here, for example an invented one, may belong to any request of
// the session.
func (r *running) restOf(at place, event string) (of []*tracked, stopped bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, near := range []func(place) bool{at.same, at.sameAgent} {
		known := func(p past) bool { return near(p.place) && p.events.has(event) }
		if slices.ContainsFunc(r.stopped, known) {
			return nil, true
		}
		for _, t := range r.calls {
			if near(t.place) && t.events.has(event) {
				return []*tracked{t}, false
			}
		}
		if slices.ContainsFunc(r.finished, known) {
			return nil, false
		}
	}
	if slices.ContainsFunc(r.stopped, func(p past) bool { return at.same(p.place) }) {
		return nil, true
	}
	for _, t := range r.calls {
		if t.answers && at.same(t.place) {
			of = append(of, t)
		}
	}
	return of, false
}

// done ends the connection of a request. One that goes on without stays
// tracked until its answer was fetched, it is stopped or its time is up.
func (r *running) done(t *tracked, goesOn bool, now time.Time) {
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
	if goesOn && !t.over {
		t.waiting, t.left = true, now
		r.expire(now)
		return
	}
	r.forget(t)
}

func (r *running) remove(t *tracked) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.forget(t)
}

func (r *running) forget(t *tracked) {
	if r.calls[t.attempt] != t {
		return
	}
	delete(r.calls, t.attempt)
	if !t.stopped && !t.lapsed && len(t.rest) == 0 && t.events.Any() {
		r.finished = remember(r.finished, t)
	}
}

// ended keeps the event ids of a stopped request, whose answer nobody may
// fetch any more.
func (r *running) ended(t *tracked) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = remember(r.stopped, t)
	t.over = true
	if t.waiting {
		r.forget(t)
	}
}

// expire gives up requests that wait for too long, or are too many.
func (r *running) expire(now time.Time) {
	var oldest *tracked
	n := 0
	for _, t := range r.calls {
		if !t.waiting || t.fetching > 0 || t.stopped {
			continue
		}
		if now.Sub(t.left) >= waitsFor {
			t.lapsed = true
			r.forget(t)
			continue
		}
		n++
		if oldest == nil || t.left.Before(oldest.left) {
			oldest = t
		}
	}
	if n > maxWaiting {
		oldest.lapsed = true
		r.forget(oldest)
	}
}

// answers reports whether a request gets an answer of its own.
func answers(m message.Message) bool { return m.Kind == message.Request && m.ID != nil }
