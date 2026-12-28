package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// lateStore holds appends of several records until open is closed. With
// lost set, the next one is written and reported as failed.
type lateStore struct {
	*memstore.Store
	open chan struct{}
	lost atomic.Bool
}

func (s *lateStore) AppendAll(ctx context.Context, seal func(int64, string) ([][]byte, error)) error {
	<-s.open
	err := s.Store.AppendAll(ctx, seal)
	if err == nil && s.lost.CompareAndSwap(true, false) {
		return errors.New("connection lost")
	}
	return err
}

func refusing(t *testing.T) (f fixture, s *lateStore, stop func()) {
	t.Helper()
	f = setup(t, trusting{})
	f.state.Modes["ci"] = policy.Enforce
	s = &lateStore{Store: f.store, open: make(chan struct{})}
	f.g.j = journal.New(s, func() time.Time { return t0.Add(time.Hour) })
	return f, s, f.g.RefuseFirst(func(int, error) {})
}

func (f fixture) refusals(t *testing.T) (attempts []string) {
	t.Helper()
	for _, line := range f.store.Lines() {
		var d record.Decision
		if record.DecodeAs(line, &d) == nil && !d.Forwarded {
			attempts = append(attempts, d.Attempt)
		}
	}
	if _, err := f.g.j.Verify(context.Background()); err != nil {
		t.Error(err)
	}
	return attempts
}

func TestRefusalDoesNotWaitForItsRecord(t *testing.T) {
	f, s, stop := refusing(t)
	var want []string
	for range 200 {
		v := f.ask("deploy-prod", "")
		if v.Forward || v.Status != 200 || !strings.Contains(string(v.Body), "denied (not_allowed), record pending, attempt "+v.Attempt) {
			t.Fatalf("%+v %s", v, v.Body)
		}
		want = append(want, v.Attempt)
	}
	if got := f.refusals(t); len(got) != 0 {
		t.Fatalf("%d on record before the journal took any", len(got))
	}
	if v := f.ask("run-tests", ""); !v.Forward || v.Seq == 0 || lastDecision(t, f.store).Attempt != v.Attempt {
		t.Fatalf("an allowed call is recorded first: %+v", v)
	}
	close(s.open)
	stop()
	if got := f.refusals(t); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("recorded %v", got)
	}
	if d := lastDecision(t, f.store); d.TS != record.Time(t0) {
		t.Errorf("recorded with the time %s, decided at %s", d.TS, record.Time(t0))
	}
}

func TestTooManyLateRefusalsWaitForAPlace(t *testing.T) {
	f, s, stop := refusing(t)
	for range maxLate {
		f.ask("deploy-prod", "")
	}
	answered := make(chan Verdict)
	go func() { answered <- f.ask("deploy-prod", "") }()
	select {
	case v := <-answered:
		t.Fatalf("no place, and answered: %+v", v)
	case <-time.After(50 * time.Millisecond):
	}
	close(s.open)
	if v := <-answered; v.Forward || v.Status != 200 {
		t.Fatalf("%+v", v)
	}
	stop()
	if got := f.refusals(t); len(got) != maxLate+1 {
		t.Fatalf("%d on record", len(got))
	}
}

func TestNoPlaceAndNoJournal(t *testing.T) {
	f, s, stop := refusing(t)
	defer stop()
	f.store.Break(errors.New("down"))
	defer f.store.Break(nil)
	for range maxLate {
		f.ask("deploy-prod", "")
	}
	close(s.open)
	until(t, f.g.RefusalsStuck)
	if v := f.ask("deploy-prod", ""); v.Status != 503 || v.Forward {
		t.Fatalf("%+v", v)
	}
}

func TestLargeRefusalIsRecordedFirst(t *testing.T) {
	f, s, stop := refusing(t)
	if v := f.ask(strings.Repeat("x", maxLateBody), ""); v.Forward || v.Seq == 0 {
		t.Fatalf("%+v", v)
	}
	close(s.open)
	stop()
}

func TestRefusalsOutliveAJournalFailure(t *testing.T) {
	f, s, stop := refusing(t)
	close(s.open)
	f.store.Break(errors.New("down"))
	v := f.ask("deploy-prod", "")
	if v.Forward || v.Status != 200 {
		t.Fatalf("%+v", v)
	}
	until(t, f.g.RefusalsStuck)
	if v := f.ask("run-tests", ""); v.Forward || v.Status != 503 {
		t.Fatalf("an allowed call without a record: %+v", v)
	}
	f.store.Break(nil)
	until(t, func() bool { return !f.g.RefusalsStuck() })
	stop()
	if got := f.refusals(t); fmt.Sprint(got) != fmt.Sprint([]string{v.Attempt}) {
		t.Fatalf("recorded %v", got)
	}
}

// TestNoRefusalIsRecordedTwice: an append that reported a failure may have
// reached the journal, and others may have written since.
func TestNoRefusalIsRecordedTwice(t *testing.T) {
	f, s, stop := refusing(t)
	s.lost.Store(true)
	v := f.ask("deploy-prod", "")
	close(s.open)
	until(t, f.g.RefusalsStuck)
	f.ask("run-tests", "")
	w := f.ask("deploy-prod", "")
	until(t, func() bool { return !f.g.RefusalsStuck() })
	stop()
	if got := f.refusals(t); fmt.Sprint(got) != fmt.Sprint([]string{v.Attempt, w.Attempt}) {
		t.Fatalf("recorded %v, want %v and %v", got, v.Attempt, w.Attempt)
	}
}

func TestRefusalsAfterStopAreRecordedFirst(t *testing.T) {
	f, s, stop := refusing(t)
	close(s.open)
	stop()
	if v := f.ask("deploy-prod", ""); v.Seq == 0 {
		t.Fatalf("%+v", v)
	}
}

func until(t *testing.T, done func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out")
		}
	}
}

// TestModelRefusalIsRecordedFirst: a person approves it by its number.
func TestModelRefusalIsRecordedFirst(t *testing.T) {
	f := reviewed(t, &answering{verdict: policy.VerdictAsk}, "deny")
	stop := f.g.RefuseFirst(func(int, error) {})
	defer stop()
	if v := f.ask("run-tests", ""); v.Forward || v.Seq == 0 {
		t.Fatalf("%+v", v)
	}
}
