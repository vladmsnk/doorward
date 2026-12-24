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
}

// Batch is what a poll returned: signed events by their id, and what the
// provider says of the stream they came from.
type Batch struct {
	Events map[string]string
	Stream identity.Stream
}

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

// ErrRepeated: the event was accepted before.
var ErrRepeated = errors.New("standing: the event was accepted before")

// keyPatience is how long an event signed with an unknown key is left
// with the provider: after a key change, its keys are read again within
// that time.
const keyPatience = 2 * time.Minute

// maxPolls ends a round with a provider that sends what it was told is done.
const maxPolls = 50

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
	// unknown key since when, those whose record waits, and the last
	// signal record read.
	answers Answers
	strange map[string]time.Time
	waiting map[string]bool
	last    int64

	mu sync.Mutex
	// written tells of each accepted event whether its record is.
	written  map[string]bool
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

// Round reads what other instances accepted, then asks the provider and
// answers it until nothing is left to answer. Only one may run at a time.
func (e *Events) Round(ctx context.Context) ([]Rejected, error) {
	var rejected []Rejected
	for range maxPolls {
		if err := e.readJournal(ctx); err != nil {
			return rejected, err
		}
		b, err := e.src.Poll(ctx, e.answers)
		if err != nil {
			return rejected, err
		}
		e.answers = Answers{Refused: map[string]error{}}
		for id, token := range b.Events {
			if err := e.take(ctx, id, token, b.Stream); err != nil {
				rejected = append(rejected, Rejected{id, err})
			}
		}
		e.mu.Lock()
		e.heard = e.now()
		e.mu.Unlock()
		if len(e.answers.Done)+len(e.answers.Refused) == 0 {
			break
		}
	}
	return rejected, nil
}

// take applies one event and decides its answer. The error says why it
// stopped nothing.
func (e *Events) take(ctx context.Context, id, token string, s identity.Stream) error {
	event, err := e.verifier.VerifyEvent(ctx, token, s)
	if errors.Is(err, identity.ErrKid) {
		since, seen := e.strange[id]
		if !seen {
			e.strange[id] = e.now()
			return err
		}
		if e.now().Sub(since) < keyPatience {
			return nil
		}
	}
	delete(e.strange, id)
	if err != nil {
		e.answers.Refused[id] = err
		return err
	}
	if event.Name == "" {
		e.answers.Done = append(e.answers.Done, id)
		return nil
	}
	e.mu.Lock()
	written, known := e.written[event.JTI]
	e.mu.Unlock()
	if known {
		// An event whose record waits comes again until it is written.
		if !written {
			return nil
		}
		e.answers.Done = append(e.answers.Done, id)
		if e.waiting[event.JTI] {
			delete(e.waiting, event.JTI)
			return nil
		}
		return ErrRepeated
	}
	recorded := make(chan struct{})
	e.accept(event, gateway.Withdrawn{Event: event.JTI, At: e.now(), Recorded: recorded}, false)
	sig := signalOf(event, token)
	if e.gw.RecordSignal(sig, e.last) {
		e.mu.Lock()
		e.written[event.JTI] = true
		e.mu.Unlock()
		e.answers.Done = append(e.answers.Done, id)
	} else {
		e.waiting[event.JTI] = true
	}
	close(recorded)
	return nil
}

// accept remembers an event and stops what it covers, in this order: a
// request not tracked yet finds the event when it is.
func (e *Events) accept(event identity.Event, w gateway.Withdrawn, written bool) {
	e.mu.Lock()
	e.written[event.JTI] = written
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

func (e *Events) readJournal(ctx context.Context) error {
	return e.j.Scan(ctx, e.last, []string{record.KindSignal}, func(line []byte) error {
		var sig record.Signal
		if err := record.DecodeAs(line, &sig); err != nil {
			return err
		}
		e.last = sig.Seq
		e.mu.Lock()
		_, known := e.written[sig.JTI]
		e.written[sig.JTI] = true
		e.mu.Unlock()
		if known || sig.Issuer != e.issuer {
			return nil
		}
		event := identity.Event{JTI: sig.JTI, Issuer: sig.Issuer, Name: sig.Event, Session: sig.Session, Subject: sig.Subject}
		event.Before, _ = time.Parse(record.TimeLayout, sig.Before)
		at, _ := time.Parse(record.TimeLayout, sig.TS)
		e.accept(event, gateway.Withdrawn{Event: sig.JTI, At: at}, true)
		return nil
	})
}

func signalOf(e identity.Event, token string) *record.Signal {
	return &record.Signal{JTI: e.JTI, Issuer: e.Issuer, Event: e.Name, Session: e.Session, Subject: e.Subject,
		Before: record.Time(e.Before), SHA256: record.HashOf([]byte(token))}
}
