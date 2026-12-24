package standing

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

const issuer = "https://idp.example"

// transmitter keeps events until they are answered. A token is the
// event's description: "session s-1", "person anna", "other", "forged"
// or "strange key".
type transmitter struct {
	pending map[string]string
	// audience is ours only once the settings are read again, if later.
	later   bool
	rereads int
	done    []string
	refused map[string]error
	down    bool
	deaf    bool // sends again what was answered
	polls   int
}

func (s *transmitter) Poll(_ context.Context, a Answers) (Batch, error) {
	s.polls++
	if s.down {
		return Batch{}, errors.New("down")
	}
	if a.Reread {
		s.rereads++
		s.later = false
	}
	audience := "us"
	if s.later {
		audience = "us before"
	}
	s.done = append(s.done, a.Done...)
	maps.Copy(s.refused, a.Refused)
	if !s.deaf {
		for _, id := range append(slices.Collect(maps.Keys(a.Refused)), a.Done...) {
			delete(s.pending, id)
		}
	}
	return Batch{Events: maps.Clone(s.pending), Stream: identity.Stream{Audience: []string{audience}}}, nil
}

type words struct{ now func() time.Time }

func (w words) VerifyEvent(_ context.Context, token string, s identity.Stream) (identity.Event, error) {
	what, whom, _ := strings.Cut(token, " ")
	e := identity.Event{JTI: "jti of " + token, Issuer: issuer, Name: identity.SessionRevoked, Before: w.now()}
	switch {
	case what == "forged":
		return identity.Event{}, identity.ErrSignature
	case what == "misaddressed" || s.Audience[0] != "us":
		return identity.Event{}, identity.ErrAudience
	case what == "strange":
		return identity.Event{}, identity.ErrKid
	case what == "unreadable":
		return identity.Event{}, ErrKeysUnread
	case what == "session":
		e.Session, e.Subject = whom, "anna"
	case what == "person":
		e.Subject, e.Name = whom, identity.AccountDisabled
	case what == "other":
		e.Name = ""
	}
	return e, nil
}

// door is the gateway: it writes a note of each call, in order.
type door struct {
	j     *journal.Journal
	notes []string
	ready map[string]<-chan struct{}
	asked func(identity.Claims) (gateway.Withdrawn, bool)
	down  bool
	queue []*record.Signal
}

var annaToken = identity.Claims{Sub: "anna", Sid: "s-1", Iat: at(1_700_000_000)}

func at(s float64) *float64 { return &s }

func (d *door) StopCovered(covers func(identity.Claims) bool, w gateway.Withdrawn) {
	if _, known := d.asked(annaToken); covers(annaToken) && !known {
		d.notes = append(d.notes, "a request that is tracked only now would be missed")
	}
	d.notes = append(d.notes, fmt.Sprintf("stop %s %v", w.Event, covers(annaToken)))
	d.ready[w.Event] = w.Recorded
}

func (d *door) RecordSignal(sig *record.Signal, _ int64) bool {
	select {
	case <-d.ready[sig.JTI]:
		d.notes = append(d.notes, "stops may be recorded before their cause")
	default:
	}
	d.notes = append(d.notes, "record "+sig.JTI)
	if d.down {
		d.queue = append(d.queue, sig)
		return false
	}
	return d.j.Append(context.Background(), sig) == nil
}

type listener struct {
	*Events
	clock *clock
	src   *transmitter
	door  *door
}

func listen(store *memstore.Store) *listener {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	j := journal.New(store, c.now)
	l := &listener{clock: c, src: &transmitter{pending: map[string]string{}, refused: map[string]error{}}, door: &door{j: j, ready: map[string]<-chan struct{}{}}}
	l.Events = NewEvents(issuer, l.src, words{c.now}, l.door, j, c.now)
	l.door.asked = l.Covered
	return l
}

func (l *listener) round(t *testing.T) []Rejected {
	t.Helper()
	if err := l.Read(context.Background()); err != nil {
		t.Fatal(err)
	}
	r, err := l.Round(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func signals(t *testing.T, j *journal.Journal) int {
	t.Helper()
	n := 0
	if err := j.Scan(context.Background(), 0, []string{record.KindSignal}, func([]byte) error { n++; return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAnEventStopsIsRecordedAndAnswered(t *testing.T) {
	l := listen(&memstore.Store{})
	l.src.pending["1"] = "session s-1"
	if r := l.round(t); len(r) != 0 {
		t.Fatalf("%v", r)
	}
	want := []string{"stop jti of session s-1 true", "record jti of session s-1"}
	if !slices.Equal(l.door.notes, want) || !slices.Equal(l.src.done, []string{"1"}) || signals(t, l.door.j) != 1 {
		t.Fatalf("%q, answered %v", l.door.notes, l.src.done)
	}
	select {
	case <-l.door.ready["jti of session s-1"]:
	default:
		t.Fatal("the stop records wait for ever")
	}
	var w gateway.Withdrawn
	if err := l.standing(annaToken); !errors.As(err, &w) || w.Event != "jti of session s-1" {
		t.Fatalf("a new call: %v", err)
	}
	if err := l.standing(identity.Claims{Sub: "anna", Sid: "s-2", Iat: at(1_700_000_000)}); err != nil {
		t.Fatalf("another session of the person: %v (W-2)", err)
	}
}

// TestA11NothingStops: events that are forged, misaddressed, repeated or
// of no interest.
func TestA11NothingStops(t *testing.T) {
	l := listen(&memstore.Store{})
	l.src.pending = map[string]string{"1": "forged", "2": "other", "3": "strange key"}
	r := l.round(t)
	reasons := map[string]error{}
	for _, x := range r {
		reasons[x.ID] = x.Err
	}
	if len(r) != 2 || !errors.Is(reasons["1"], identity.ErrSignature) || !errors.Is(reasons["3"], identity.ErrKid) {
		t.Fatalf("rejected %v", r)
	}
	if len(l.door.notes) != 0 || signals(t, l.door.j) != 0 {
		t.Fatalf("%q", l.door.notes)
	}
	if !slices.Equal(l.src.done, []string{"2"}) || len(l.src.refused) != 1 || l.src.refused["1"] == nil {
		t.Fatalf("done %v, refused %v", l.src.done, l.src.refused)
	}

	l.src.pending = map[string]string{"4": "session s-1"}
	l.round(t)
	l.door.notes = nil
	l.src.pending = map[string]string{"5": "session s-1"}
	if r := l.round(t); len(r) != 1 || r[0].ID != "5" || !errors.Is(r[0].Err, ErrRepeated) {
		t.Fatalf("repeated: %v", r)
	}
	if len(l.door.notes) != 0 || signals(t, l.door.j) != 1 || !slices.Contains(l.src.done, "5") {
		t.Fatalf("a repeated event: %q, answered %v", l.door.notes, l.src.done)
	}
}

// TestAnEventSignedWithAnUnknownKeyIsNotLost: the provider may have
// changed its keys; the event must still be there when they are read.
func TestAnEventSignedWithAnUnknownKeyIsNotLost(t *testing.T) {
	l := listen(&memstore.Store{})
	l.src.pending["1"] = "strange key"
	if r := l.round(t); len(r) != 1 {
		t.Fatalf("%v", r)
	}
	l.clock.pass(keyPatience - time.Second)
	if r := l.round(t); len(r) != 0 || len(l.src.refused) != 0 {
		t.Fatalf("reported again %v, refused %v", r, l.src.refused)
	}
	l.clock.pass(time.Second)
	if r := l.round(t); len(r) != 1 || len(l.src.refused) != 1 {
		t.Fatalf("given up: %v, refused %v", r, l.src.refused)
	}
}

// TestAnEventIsNotRefusedWhileTheKeysCannotBeRead: it may be genuine.
func TestAnEventIsNotRefusedWhileTheKeysCannotBeRead(t *testing.T) {
	l := listen(&memstore.Store{})
	l.src.pending["1"] = "unreadable keys"
	if r := l.round(t); len(r) != 1 || !errors.Is(r[0].Err, ErrKeysUnread) {
		t.Fatalf("%v", r)
	}
	l.clock.pass(time.Hour)
	if r := l.round(t); len(r) != 0 || len(l.src.refused) != 0 {
		t.Fatalf("reported again %v, refused %v", r, l.src.refused)
	}
	l.src.pending["1"] = "session s-1"
	l.round(t)
	if _, ok := l.Covered(annaToken); !ok {
		t.Fatal("the event is lost")
	}
}

// TestTheAudienceMayHaveChanged: an administrator can give the event
// stream another audience at any time.
func TestTheAudienceMayHaveChanged(t *testing.T) {
	l := listen(&memstore.Store{})
	l.src.later = true
	l.src.pending["1"] = "session s-1"
	if r := l.round(t); len(r) != 0 || len(l.src.refused) != 0 {
		t.Fatalf("rejected %v, refused %v", r, l.src.refused)
	}
	if _, ok := l.Covered(annaToken); !ok || !slices.Equal(l.src.done, []string{"1"}) {
		t.Fatalf("the event is lost; answered %v", l.src.done)
	}
	l.src.pending["2"] = "misaddressed"
	if r := l.round(t); len(r) != 1 || !errors.Is(r[0].Err, identity.ErrAudience) || l.src.refused["2"] == nil || l.src.rereads != 2 {
		t.Fatalf("meant for another: %v, refused %v, settings read %d times", r, l.src.refused, l.src.rereads)
	}
}

type noJournal struct{}

func (noJournal) Scan(context.Context, int64, []string, func([]byte) error) error {
	return errors.New("no database")
}

// TestA8EventsStopWithoutTheJournal: stop first, record second.
func TestA8EventsStopWithoutTheJournal(t *testing.T) {
	l := listen(&memstore.Store{})
	l.j, l.door.down = noJournal{}, true
	l.src.pending["1"] = "session s-1"
	if err := l.Read(context.Background()); err == nil {
		t.Fatal("nobody hears that the journal cannot be read")
	}
	if _, err := l.Round(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(l.door.notes, []string{"stop jti of session s-1 true", "record jti of session s-1"}) || len(l.src.done) != 0 {
		t.Fatalf("%q, answered %v", l.door.notes, l.src.done)
	}
}

func TestAnEventIsAnsweredOnlyWhenWritten(t *testing.T) {
	l := listen(&memstore.Store{})
	l.door.down = true
	l.src.pending["1"] = "person anna"
	for range 3 {
		if r := l.round(t); len(r) != 0 {
			t.Fatalf("%v", r)
		}
	}
	if len(l.src.done) != 0 || len(l.door.queue) != 1 || l.door.notes[0] != "stop jti of person anna true" {
		t.Fatalf("answered %v, %d records wait, %q", l.src.done, len(l.door.queue), l.door.notes)
	}
	if err := l.door.j.Append(context.Background(), l.door.queue[0]); err != nil {
		t.Fatal(err)
	}
	if r := l.round(t); len(r) != 0 || !slices.Equal(l.src.done, []string{"1"}) {
		t.Fatalf("once written: %v, answered %v", r, l.src.done)
	}
}

// TestAnotherInstanceAndARestart: what one instance accepted, another
// reads from the journal, whenever it starts.
func TestAnotherInstanceAndARestart(t *testing.T) {
	store := &memstore.Store{}
	a, b := listen(store), listen(store)
	b.round(t)
	a.src.pending["1"] = "person anna"
	a.round(t)
	b.clock.pass(time.Second)
	b.round(t)
	late := listen(store)
	late.round(t)
	for name, l := range map[string]*listener{"running": b, "started later": late} {
		if !slices.Equal(l.door.notes, []string{"stop jti of person anna true"}) {
			t.Errorf("%s: %q", name, l.door.notes)
		}
		w, ok := l.Covered(annaToken)
		if !ok || w.Recorded != nil || !w.At.Equal(a.clock.now()) {
			t.Errorf("%s: %+v %v", name, w, ok)
		}
		if err := l.standing(identity.Claims{Sub: "anna", Iat: at(1_800_000_001)}); err != nil {
			t.Errorf("%s: a token issued later: %v", name, err)
		}
	}
	foreign := NewEvents("https://new.example", a.src, words{a.clock.now}, a.door, a.door.j, a.clock.now)
	if err := foreign.Read(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := foreign.Covered(annaToken); ok {
		t.Error("an event of another issuer covers a person of this one")
	}
}

// TestAProviderThatHangs keeps no event of another instance from working
// here (W-3).
func TestAProviderThatHangs(t *testing.T) {
	store := &memstore.Store{}
	a, b := listen(store), listen(store)
	polls := make(chan struct{})
	b.Events.src = hanging{polls}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { defer close(ended); _, _ = b.Round(ctx) }()
	<-polls
	a.src.pending["1"] = "person anna"
	a.round(t)
	if err := b.Read(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(b.door.notes, []string{"stop jti of person anna true"}) {
		t.Errorf("%q", b.door.notes)
	}
	cancel()
	<-ended
}

type hanging struct{ began chan struct{} }

func (h hanging) Poll(ctx context.Context, _ Answers) (Batch, error) {
	h.began <- struct{}{}
	<-ctx.Done()
	return Batch{}, ctx.Err()
}

// TestReadingWhileAsking: two instances get the same events while both
// read the journal. Each event is recorded once, and none is lost.
func TestReadingWhileAsking(t *testing.T) {
	store := &memstore.Store{}
	const events = 30
	var all []*listener
	for range 2 {
		l := listen(store)
		l.gw, _ = guarded(store)
		for i := range events {
			l.src.pending[strconv.Itoa(i)] = "person p" + strconv.Itoa(i)
		}
		all = append(all, l)
	}
	var wg sync.WaitGroup
	for _, l := range all {
		quit := make(chan struct{})
		wg.Go(func() {
			defer close(quit)
			for n := -1; n != 0; {
				if _, err := l.Round(context.Background()); err != nil {
					t.Error(err)
				}
				n = len(l.src.pending)
			}
		})
		wg.Go(func() {
			for {
				if err := l.Read(context.Background()); err != nil {
					t.Error(err)
				}
				select {
				case <-quit:
					return
				case <-time.After(time.Millisecond):
				}
			}
		})
	}
	wg.Wait()
	if n := signals(t, all[0].j.(*journal.Journal)); n != events {
		t.Errorf("%d records of %d events", n, events)
	}
	for _, l := range all {
		for i := range events {
			if _, ok := l.Covered(identity.Claims{Sub: "p" + strconv.Itoa(i), Iat: at(1)}); !ok {
				t.Fatalf("event %d is lost", i)
			}
		}
	}
}

// overtaken is a gateway that another instance beats to the record.
type overtaken struct {
	*gateway.Gateway
	meanwhile func()
}

func (g overtaken) StopCovered(covers func(identity.Claims) bool, w gateway.Withdrawn) {
	g.Gateway.StopCovered(covers, w)
	g.meanwhile()
}

// TestAnotherInstanceRecordsFirst, and this one reads that before it
// writes its own.
func TestAnotherInstanceRecordsFirst(t *testing.T) {
	store := &memstore.Store{}
	a, b := listen(store), listen(store)
	g, _ := guarded(store)
	b.gw = overtaken{g, func() {
		a.round(t)
		if err := b.Read(context.Background()); err != nil {
			t.Error(err)
		}
	}}
	a.src.pending["1"], b.src.pending["1"] = "person anna", "person anna"
	b.round(t)
	if n := signals(t, a.door.j); n != 1 {
		t.Errorf("%d records of one event", n)
	}
}

func TestAnOlderEventDoesNotNarrowALaterOne(t *testing.T) {
	l := listen(&memstore.Store{})
	later := identity.Event{JTI: "later", Issuer: issuer, Name: identity.AccountDisabled, Subject: "anna", Before: l.clock.now()}
	older := later
	older.JTI, older.Before = "older", later.Before.Add(-time.Hour)
	l.accept(later, gateway.Withdrawn{Event: "later"})
	l.accept(older, gateway.Withdrawn{Event: "older"})
	if w, ok := l.Covered(identity.Claims{Sub: "anna", Iat: at(1_800_000_000)}); !ok || w.Event != "later" {
		t.Fatalf("%+v %v", w, ok)
	}
}

func TestNoNewsFromTheProvider(t *testing.T) {
	l := listen(&memstore.Store{})
	if err := l.standing(annaToken); !errors.Is(err, gateway.ErrProviderUnreachable) {
		t.Fatalf("before the first answer: %v", err)
	}
	l.round(t)
	l.src.down = true
	l.clock.pass(29 * time.Second)
	if _, err := l.Round(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if err := l.standing(annaToken); err != nil {
		t.Fatalf("after 29 s: %v", err)
	}
	l.clock.pass(time.Second)
	if err := l.standing(annaToken); !errors.Is(err, gateway.ErrProviderUnreachable) {
		t.Fatalf("after 30 s: %v", err)
	}
	if err := l.standing(identity.Claims{Sub: "anna"}); !errors.Is(err, identity.ErrNoIat) {
		t.Fatalf("a token without iat: %v", err)
	}
}

func TestAProviderThatNeverStopsSending(t *testing.T) {
	l := listen(&memstore.Store{})
	l.src.deaf = true
	l.src.pending["1"] = "other"
	l.round(t)
	if l.src.polls != maxPolls {
		t.Fatalf("%d polls in one round", l.src.polls)
	}
}

func TestBothWaysToHearOfAWithdrawal(t *testing.T) {
	gone := "no"
	cases := []struct{ events, tokens, want string }{
		{"covered", "yes", gone},
		{"clear", "no", gone},
		{"clear", "yes", "yes"},
		{"silent", "no", gone},
		{"silent", "yes", "unreachable"},
		{"clear", "down", "unreachable"},
	}
	for _, x := range cases {
		l := listen(&memstore.Store{})
		if x.events != "silent" {
			l.round(t)
		}
		if x.events == "covered" {
			l.src.pending["1"] = "session s-1"
			l.round(t)
		}
		ask := &provider{}
		ask.answer.Store(x.tokens)
		p := Provider{Events: l.Events, Tokens: NewIntrospection(ask, l.clock.now)}
		if got := told(p.Standing(context.Background(), "t", annaToken)); got != x.want {
			t.Errorf("events %s, tokens %s: %s, want %s", x.events, x.tokens, got, x.want)
		}
	}
	if err := (Provider{}).Standing(context.Background(), "t", annaToken); err != nil {
		t.Errorf("neither configured: %v", err)
	}
	if _, ok := (Provider{}).Covered(annaToken); ok {
		t.Error("neither configured, and covered")
	}
}
