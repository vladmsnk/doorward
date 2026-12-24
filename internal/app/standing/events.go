package standing

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Source polls the provider for security events (RFC 8936).
type Source interface {
	Poll(ctx context.Context, a Answers) (Batch, error)
}

// Answers tells the provider what became of its events, by their id.
// Events in neither come again.
type Answers struct {
	Done    []string
	Refused map[string]error
	// Reread asks the source to read the event stream's settings first.
	Reread bool
}

// Batch is what a poll returned: signed events by their id, and what the
// provider says of the stream they came from.
type Batch struct {
	Events map[string]string
	Stream identity.Stream
}

// EventVerifier answers ErrKeysUnread when it cannot tell whether an
// event is genuine.
type EventVerifier interface {
	VerifyEvent(ctx context.Context, token string, s identity.Stream) (identity.Event, error)
}

// Gateway stops what an event covers and writes the event's record.
type Gateway interface {
	StopCovered(covers func(identity.Claims) bool, w gateway.Withdrawn)
	RecordSignal(sig *record.Signal, after int64) bool
}

type Journal interface {
	Scan(ctx context.Context, after int64, kinds []string, fn func(line []byte) error) error
}

// Rejected is an event that stopped nothing, and why.
type Rejected struct {
	ID  string
	Err error
}

var (
	// ErrRepeated: the event was accepted before.
	ErrRepeated = errors.New("standing: the event was accepted before")
	// ErrKeysUnread: signed with an unknown key while the provider's keys
	// cannot be read. Such an event is never refused.
	ErrKeysUnread = errors.New("standing: the provider's keys cannot be read, so the event waits")
)

// keyPatience is how long an event signed with an unknown key is left
// with the provider: after a key change, its keys are read again within
// that time.
const keyPatience = 2 * time.Minute

const (
	// maxPolls ends a round with a provider that sends what it was told is done.
	maxPolls = 50
	// journalTime is how long a round waits for its records to be written
	// before it asks for the next events.
	journalTime = time.Second
)

// Events holds every accepted security event, from the provider and from
// other instances by way of the journal.
type Events struct {
	issuer   string
	src      Source
	verifier EventVerifier
	gw       Gateway
	j        Journal
	now      func() time.Time

	// Used by Round alone: the answers it owes, the events signed with an
	// unknown key since when, those not meant for us by the settings read
	// so far, and those whose record waits.
	answers      Answers
	strange      map[string]time.Time
	misaddressed map[string]bool
	waiting      map[string]bool

	mu sync.Mutex
	// written tells of each accepted event whether its record is. It holds
	// every signal record up to last.
	written  map[string]bool
	last     int64
	sessions map[string]gateway.Withdrawn
	people   map[string]departure
	heard    time.Time
}

// departure is the latest event that withdrew a person's tokens.
type departure struct {
	event identity.Event
	why   gateway.Withdrawn
}

func NewEvents(issuer string, src Source, v EventVerifier, gw Gateway, j Journal, now func() time.Time) *Events {
	return &Events{issuer: issuer, src: src, verifier: v, gw: gw, j: j, now: now,
		strange: map[string]time.Time{}, waiting: map[string]bool{}, written: map[string]bool{}, sessions: map[string]gateway.Withdrawn{}, people: map[string]departure{}}
}

// Round asks the provider and answers it until nothing is left to answer.
// Only one round may run at a time.
func (e *Events) Round(ctx context.Context) ([]Rejected, error) {
	var rejected []Rejected
	e.misaddressed = map[string]bool{}
	for range maxPolls {
		b, err := e.src.Poll(ctx, e.answers)
		if err != nil {
			return rejected, err
		}
		e.answers = Answers{Refused: map[string]error{}}
		// Read before the events are looked up: one that another instance
		// records from here on lies behind it.
		e.mu.Lock()
		after := e.last
		e.mu.Unlock()
		var accepted []signal
		for id, token := range b.Events {
			sig, err := e.take(ctx, id, token, b.Stream)
			if err != nil {
				rejected = append(rejected, Rejected{id, err})
			}
			if sig != nil {
				accepted = append(accepted, *sig)
			}
		}
		e.record(ctx, accepted, after)
		e.mu.Lock()
		e.heard = e.now()
		e.mu.Unlock()
		if len(e.answers.Done)+len(e.answers.Refused) == 0 && !e.answers.Reread {
			break
		}
	}
	return rejected, nil
}

// signal is an accepted event whose record is to be written.
type signal struct {
	id       string
	rec      *record.Signal
	recorded chan struct{}
}

// record writes the records of accepted events and answers those written
// in time. The others go on being written while the next events are asked
// for, which must not wait for a slow journal (W-3); they come again
// until they are written.
func (e *Events) record(ctx context.Context, accepted []signal, after int64) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, s := range accepted {
			if e.gw.RecordSignal(s.rec, after) {
				e.mu.Lock()
				e.written[s.rec.JTI] = true
				e.mu.Unlock()
			}
			close(s.recorded)
		}
	}()
	select {
	case <-done:
	case <-time.After(journalTime):
	case <-ctx.Done():
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range accepted {
		if e.written[s.rec.JTI] {
			e.answers.Done = append(e.answers.Done, s.id)
		} else {
			e.waiting[s.rec.JTI] = true
		}
	}
}

// take applies one event and decides its answer, or returns its record.
// The error says why it stopped nothing.
func (e *Events) take(ctx context.Context, id, token string, s identity.Stream) (*signal, error) {
	event, err := e.verifier.VerifyEvent(ctx, token, s)
	if errors.Is(err, identity.ErrKid) || errors.Is(err, ErrKeysUnread) {
		since, seen := e.strange[id]
		if !seen || errors.Is(err, ErrKeysUnread) {
			e.strange[id] = e.now()
		}
		if !seen {
			return nil, err
		}
		if errors.Is(err, ErrKeysUnread) || e.now().Sub(since) < keyPatience {
			return nil, nil
		}
	}
	if errors.Is(err, identity.ErrAudience) && !e.misaddressed[id] {
		e.misaddressed[id], e.answers.Reread = true, true
		return nil, nil
	}
	delete(e.strange, id)
	if err != nil {
		e.answers.Refused[id] = err
		return nil, err
	}
	if event.Name == "" {
		e.answers.Done = append(e.answers.Done, id)
		return nil, nil
	}
	e.mu.Lock()
	written, known := e.written[event.JTI]
	if !known {
		e.written[event.JTI] = false
	}
	e.mu.Unlock()
	if known {
		// An event whose record waits comes again until it is written.
		if !written {
			return nil, nil
		}
		e.answers.Done = append(e.answers.Done, id)
		if e.waiting[event.JTI] {
			delete(e.waiting, event.JTI)
			return nil, nil
		}
		return nil, ErrRepeated
	}
	recorded := make(chan struct{})
	e.accept(event, gateway.Withdrawn{Event: event.JTI, At: e.now(), Recorded: recorded})
	return &signal{id, signalOf(event, token), recorded}, nil
}

// accept remembers an event and stops what it covers, in this order: a
// request not tracked yet finds the event when it is.
func (e *Events) accept(event identity.Event, w gateway.Withdrawn) {
	e.mu.Lock()
	if event.Session != "" {
		e.sessions[event.Session] = w
	} else if was, ok := e.people[event.Subject]; !ok || was.event.Before.Before(event.Before) {
		e.people[event.Subject] = departure{event, w}
	}
	e.mu.Unlock()
	e.gw.StopCovered(event.Covers, w)
}

// Covered finds the event that withdrew a token, if any.
func (e *Events) Covered(c identity.Claims) (gateway.Withdrawn, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if w, ok := e.sessions[c.Sid]; ok && c.Sid != "" {
		return w, true
	}
	d := e.people[c.Sub]
	return d.why, d.event.Covers(c)
}

// standing judges a token by the events known. Without news from the
// provider for too long, nobody knows (F-15).
func (e *Events) standing(c identity.Claims) error {
	if w, ok := e.Covered(c); ok {
		return w
	}
	if c.Iat == nil {
		return identity.ErrNoIat
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.now().Sub(e.heard) >= usable {
		return gateway.ErrProviderUnreachable
	}
	return nil
}

// Read applies the events recorded since the last time, by any instance:
// before the first request all there are, then every second, whether or
// not the provider answers this instance. Only one may run at a time.
func (e *Events) Read(ctx context.Context) error {
	return e.j.Scan(ctx, e.last, []string{record.KindSignal}, func(line []byte) error {
		var sig record.Signal
		if err := record.DecodeAs(line, &sig); err != nil {
			return err
		}
		e.mu.Lock()
		_, known := e.written[sig.JTI]
		e.written[sig.JTI], e.last = true, sig.Seq
		e.mu.Unlock()
		if known || sig.Issuer != e.issuer {
			return nil
		}
		event := identity.Event{JTI: sig.JTI, Issuer: sig.Issuer, Name: sig.Event, Session: sig.Session, Subject: sig.Subject}
		event.Before, _ = time.Parse(record.TimeLayout, sig.Before)
		at, _ := time.Parse(record.TimeLayout, sig.TS)
		e.accept(event, gateway.Withdrawn{Event: sig.JTI, At: at})
		return nil
	})
}

func signalOf(e identity.Event, token string) *record.Signal {
	return &record.Signal{JTI: e.JTI, Issuer: e.Issuer, Event: e.Name, Session: e.Session, Subject: e.Subject,
		Before: record.Time(e.Before), SHA256: record.HashOf([]byte(token))}
}
