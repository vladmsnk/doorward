package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/journal/memstore"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// story writes a journal with a clock that the test sets.
type story struct {
	t   *testing.T
	at  time.Time
	j   *journal.Journal
	seq int64
	// rules is the version that decides the calls.
	rules string
}

var noon = time.Date(2026, 11, 26, 14, 2, 7, 0, time.UTC)

func newStory(t *testing.T) *story {
	s := &story{t: t, at: noon, rules: hash("0")}
	s.j = journal.New(&memstore.Store{}, func() time.Time { return s.at })
	return s
}

func (s *story) write(after time.Duration, r record.Record) int64 {
	s.t.Helper()
	s.at = noon.Add(after)
	if err := s.j.Append(context.Background(), r); err != nil {
		s.t.Fatal(err)
	}
	s.seq++
	return s.seq
}

func (s *story) call(after time.Duration, attempt, agent, principal string) {
	s.write(after, &record.Decision{Attempt: attempt, Server: "ci", Method: "tools/call", Op: "triggerBuild", Tier: "write", Readable: true,
		Actor: record.Actor{Agent: agent, Principal: principal, Grade: "verified"}, Rules: s.rules, Effect: "allow", Reason: "allowed", Forwarded: true})
}

func (s *story) end(after time.Duration, attempt string) {
	s.write(after, &record.Outcome{Attempt: attempt, Status: "ok", HTTP: 200})
}

// cut is the end of a connection without the answer.
func (s *story) cut(after time.Duration, attempt string) {
	s.write(after, &record.Outcome{Attempt: attempt, Status: record.StatusUnknown})
}

func (s *story) patch(after time.Duration, p patch.Patch) (seq int64, digest string) {
	payload, err := patch.Encode(p)
	if err != nil {
		s.t.Fatal(err)
	}
	digest = patch.Digest(payload)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	return s.write(after, &record.Patch{Digest: digest, JWS: patch.Sign(payload, "anna", key), KID: "anna", Class: p.Class, RulesBefore: hash("0"), RulesAfter: hash("1")}), digest
}

func (s *story) stop(attempt, action, cause, source string, withdrawn, took time.Duration) int64 {
	at := noon.Add(withdrawn)
	return s.write(withdrawn+took, &record.Stop{Attempt: attempt, Action: action, Cause: cause, Source: source, Rules: hash("1"), Reason: "denied_by_rule",
		Withdrawn: record.Time(at), At: record.Time(at.Add(took)), MS: took.Milliseconds(), Connection: "closed", Cancel: "sent", Answer: "none"})
}

func (s *story) audit() *Audit { return New(s.j, nil, nil, nil, nil, nil) }

func hash(c string) string { return strings.Repeat(c, 64) }

func attempts(list []Affected) string {
	var out []string
	for _, x := range list {
		out = append(out, x.Attempt)
	}
	return strings.Join(out, " ")
}

func denyAll(agent string) patch.Patch {
	return patch.Withdraw(agent, []string{"ci"}, noon)
}

func check(t *testing.T, w Withdrawal, stopped, would, wentOn, unclear, finished string) {
	t.Helper()
	got := fmt.Sprintf("stopped %s, would %s, went on %s, unclear %s, finished %s", attempts(w.Stopped), attempts(w.WouldStop), attempts(w.WentOn), attempts(w.Unclear), attempts(w.Finished))
	if want := fmt.Sprintf("stopped %s, would %s, went on %s, unclear %s, finished %s", stopped, would, wentOn, unclear, finished); got != want {
		t.Errorf("%s: %s, want %s", w.What, got, want)
	}
}

func TestReportOfAPatch(t *testing.T) {
	s := newStory(t)
	s.call(-3*time.Hour, "old", "deploy-bot", "anna")
	s.end(-2*time.Hour, "old")
	s.call(-3*time.Hour, "lost", "deploy-bot", "anna")
	s.call(-2*time.Hour, "long", "deploy-bot", "anna")
	s.call(-50*time.Minute, "recent", "deploy-bot", "bob")
	s.end(-40*time.Minute, "recent")
	s.call(-time.Minute, "other", "support-bot", "anna")
	s.call(-time.Minute, "a", "deploy-bot", "anna")
	s.call(-time.Minute, "b", "deploy-bot", "bob")
	s.call(-time.Second, "observed", "deploy-bot", "anna")
	s.call(-time.Minute, "unwritten", "deploy-bot", "anna")
	s.call(-time.Minute, "running", "deploy-bot", "anna")
	s.call(-3*time.Hour, "cut long ago", "deploy-bot", "anna")
	s.cut(-2*time.Hour, "cut long ago")
	s.call(-time.Minute, "cut before", "deploy-bot", "anna")
	s.cut(-time.Second, "cut before")
	seq, digest := s.patch(0, denyAll("deploy-bot"))
	first := s.stop("a", record.Stopped, record.CausePatch, digest, 0, 9*time.Millisecond)
	s.stop("b", record.Stopped, record.CausePatch, digest, 0, 881*time.Millisecond)
	s.stop("observed", record.WouldStop, record.CausePatch, digest, 0, 5*time.Millisecond)
	s.cut(2*time.Second, "a")
	s.cut(2*time.Second, "unwritten")
	s.end(3*time.Second, "long")
	s.call(4*time.Second, "later", "deploy-bot", "anna")

	for _, n := range []int64{seq, first} {
		w, err := s.audit().Withdrawal(context.Background(), n)
		if err != nil {
			t.Fatal(err)
		}
		check(t, w, "a b", "observed", "long", "unwritten running cut before", "recent")
		if w.Seq != seq || w.By != "anna" || w.At != "2026-11-26T14:02:07.000Z" || w.LastMS() != 881 || w.Note != "Withdraws all access of deploy-bot" || !strings.HasPrefix(w.What, "narrow patch ") {
			t.Errorf("%+v", w)
		}
	}
}

// TestReportOfCallsLetInAfterwards (W-5): another instance decides by the
// rule set or the events it knows.
func TestReportOfCallsLetInAfterwards(t *testing.T) {
	report := func(s *story, seq int64) string {
		w, err := s.audit().Withdrawal(context.Background(), seq)
		if err != nil {
			t.Fatal(err)
		}
		return attempts(w.LetIn)
	}
	t.Run("a patch", func(t *testing.T) {
		s := newStory(t)
		s.call(-time.Minute, "a", "release-bot", "anna")
		seq, digest := s.patch(0, denyAll("release-bot"))
		s.stop("a", record.Stopped, record.CausePatch, digest, 0, 9*time.Millisecond)
		s.call(1500*time.Millisecond, "finished", "release-bot", "anna")
		s.end(1900*time.Millisecond, "finished")
		s.call(1500*time.Millisecond, "running", "release-bot", "boris")
		s.call(1500*time.Millisecond, "stopped", "release-bot", "boris")
		s.stop("stopped", record.Stopped, record.CausePatch, digest, 0, 2*time.Second)
		s.call(1500*time.Millisecond, "other", "deploy-bot", "anna")
		s.rules = hash("1")
		s.call(2*time.Second, "by the new rules", "release-bot", "anna")
		if got := report(s, seq); got != "finished running" {
			t.Errorf("%q", got)
		}
	})
	t.Run("an event", func(t *testing.T) {
		s := newStory(t)
		seq := s.write(0, &record.Signal{JTI: "e-1", Issuer: "https://idp.example", Event: "account-disabled", Subject: "anna", Before: record.Time(noon), SHA256: hash("5")})
		s.call(4*time.Second, "soon", "deploy-bot", "anna")
		s.call(4*time.Second, "other", "deploy-bot", "boris")
		s.call(6*time.Second, "later", "deploy-bot", "anna")
		if got := report(s, seq); got != "soon" {
			t.Errorf("%q", got)
		}
	})
}

func TestReportOfARevoke(t *testing.T) {
	s := newStory(t)
	_, grant := s.patch(-time.Hour, patch.Patch{Type: patch.Type, Class: patch.Widen, Issued: noon.Format(time.RFC3339),
		Rules: []policy.Rule{{Agent: "deploy-bot", Server: "ci", Ops: []string{"triggerBuild"}, Effect: policy.Allow}}})
	s.call(-time.Minute, "a", "deploy-bot", "anna")
	s.end(-time.Second, "a")
	seq, _ := s.patch(0, patch.Patch{Type: patch.Type, Class: patch.Revoke, Issued: noon.Format(time.RFC3339), Revoke: grant})
	w, err := s.audit().Withdrawal(context.Background(), seq)
	if err != nil {
		t.Fatal(err)
	}
	check(t, w, "", "", "", "", "a")
	if !strings.HasSuffix(w.What, "of patch "+grant[:12]) {
		t.Error(w.What)
	}
	if list, err := s.audit().Withdrawals(context.Background()); err != nil || len(list) != 0 {
		t.Errorf("a withdrawal that stopped nothing is in the list: %+v %v", list, err)
	}
}

// TestReportOfAnEventAndAToken: they are about a person, whatever agents
// worked for them.
func TestReportOfAnEventAndAToken(t *testing.T) {
	s := newStory(t)
	s.call(-time.Minute, "a", "deploy-bot", "anna")
	s.call(-time.Minute, "b", "support-bot", "anna")
	s.call(-time.Minute, "c", "deploy-bot", "bob")
	s.call(-time.Minute, "d", "support-bot", "carol")
	event := s.write(0, &record.Signal{JTI: "evt-1", Issuer: "https://idp", Event: "account-disabled", Subject: "anna", Before: record.Time(noon), SHA256: hash("a")})
	s.stop("a", record.Stopped, record.CauseEvent, "evt-1", 0, 40*time.Millisecond)
	token := s.stop("c", record.Stopped, record.CauseToken, "", time.Second, 3*time.Millisecond)
	next := s.stop("d", record.Stopped, record.CauseToken, "", 2*time.Second, 3*time.Millisecond)

	a := s.audit()
	w, err := a.Withdrawal(context.Background(), event)
	if err != nil {
		t.Fatal(err)
	}
	check(t, w, "a", "", "", "b", "")
	if w.By != "https://idp" || w.What != "account-disabled of anna, at the provider since 2026-11-26T14:02:07.000Z" {
		t.Errorf("%+v", w)
	}
	if w, err = a.Withdrawal(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	check(t, w, "c", "", "", "", "")
	list, err := a.Withdrawals(context.Background())
	if err != nil || len(list) != 3 || list[0].Seq != next || list[1].Seq != token || list[2].Seq != event || attempts(list[2].Stopped) != "a" {
		t.Errorf("%+v %v", list, err)
	}
}

// TestTokensOfTwoPeople found revoked at once are two withdrawals, those
// of one person one.
func TestTokensOfTwoPeople(t *testing.T) {
	s := newStory(t)
	s.call(-time.Minute, "a", "deploy-bot", "anna")
	s.call(-time.Minute, "b", "support-bot", "bob")
	s.call(-time.Minute, "c", "support-bot", "anna")
	for _, x := range []string{"a", "b", "c", "unwritten"} {
		s.stop(x, record.Stopped, record.CauseToken, "", 0, time.Millisecond)
	}
	list, err := s.audit().Withdrawals(context.Background())
	if err != nil || len(list) != 3 {
		t.Fatalf("%+v %v", list, err)
	}
	for i, want := range []string{"unwritten", "b", "a c"} {
		if got := attempts(list[i].Stopped); got != want {
			t.Errorf("%d: %s, want %s", i, got, want)
		}
	}
	w, err := s.audit().Withdrawal(context.Background(), list[2].Stopped[1].Stop.Seq)
	if err != nil {
		t.Fatal(err)
	}
	check(t, w, "a c", "", "", "", "")
}

// TestReportKeepsAStopWithoutADecision: the journal was down when the
// request was decided.
func TestReportKeepsAStopWithoutADecision(t *testing.T) {
	s := newStory(t)
	s.write(-time.Minute, &record.Decision{Attempt: "x", Server: "ci", Actor: record.Actor{Grade: "unknown"}, Rules: hash("0"), Effect: "allow", Reason: "allowed", Forwarded: true})
	seq, digest := s.patch(0, denyAll("deploy-bot"))
	s.stop("unseen", record.Stopped, record.CausePatch, digest, 0, time.Millisecond)
	w, err := s.audit().Withdrawal(context.Background(), seq)
	if err != nil {
		t.Fatal(err)
	}
	check(t, w, "unseen", "", "", "", "")
}

func TestNotAWithdrawal(t *testing.T) {
	s := newStory(t)
	s.call(-time.Minute, "a", "deploy-bot", "anna")
	widen, _ := s.patch(0, patch.Patch{Type: patch.Type, Class: patch.Widen, Issued: noon.Format(time.RFC3339),
		Rules: []policy.Rule{{Agent: "deploy-bot", Server: "ci", Ops: []string{"triggerBuild"}, Effect: policy.Allow}}})
	_, deny := s.patch(0, denyAll("deploy-bot"))
	lifted, _ := s.patch(0, patch.Patch{Type: patch.Type, Class: patch.Revoke, Issued: noon.Format(time.RFC3339), Revoke: deny})
	for _, seq := range []int64{0, widen, lifted, 99, -1} {
		if _, err := s.audit().Withdrawal(context.Background(), seq); !errors.Is(err, ErrNotWithdrawal) {
			t.Errorf("record %d: %v", seq, err)
		}
	}
}
