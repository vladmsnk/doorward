package record

import (
	"bytes"
	"errors"
	"flag"
	"math/rand/v2"
	"os"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite golden files")

var t0 = time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)

func sample() []Record {
	return []Record{
		&Trust{Keys: []TrustKey{{KID: "anna", Role: "human", Classes: []string{"widen", "narrow", "observe", "revoke", "settings"}, PublicKey: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}},
		&Catalog{Server: "ci", Tools: []Tool{{Name: "getJobs", Digest: HashOf([]byte("getJobs")), ReadOnly: true}}},
		&Decision{Attempt: "00112233445566aa", Server: "ci", Method: "tools/call", Op: "triggerBuild", Object: "run-tests", Tier: "unconfirmed", Readable: true,
			Actor: Actor{Agent: "deploy-bot", Principal: "anna@example.com", Client: "claude-code", Grade: "asserted"},
			Args:  &Args{Shape: map[string]any{"jobFullName": "string"}, SHA256: HashOf([]byte(`{}`))},
			Rules: HashOf([]byte("v0")), Effect: "deny", Reason: "not_allowed", Forwarded: true},
		&Outcome{Attempt: "00112233445566aa", Status: "ok", HTTP: 200, MS: 12},
		&Decision{Attempt: "00112233445566ab", Server: "ci", Method: "", Readable: false, Unreadable: "invalid_json", Tier: "unconfirmed",
			Actor: Actor{Grade: "unknown"}, Rules: HashOf([]byte("v0")), Effect: "deny", Reason: "unreadable", Forwarded: true},
		&Gap{Missed: 3, From: Time(t0), To: Time(t0.Add(time.Second))},
		&Patch{Digest: HashOf([]byte("p")), JWS: "a.b.c", KID: "anna", Class: "widen", RulesBefore: HashOf([]byte("v0")), RulesAfter: HashOf([]byte("v1"))},
	}
}

func chainOf(t *testing.T, recs []Record) [][]byte {
	t.Helper()
	var lines [][]byte
	seq, hash := int64(0), Genesis
	for i, r := range recs {
		line, err := Seal(r, seq, hash, t0.Add(time.Duration(i)*time.Millisecond))
		if err != nil {
			t.Fatalf("seal %d: %v", i, err)
		}
		lines = append(lines, line)
		h, _ := Decode(line)
		seq, hash = h.Seq, h.Hash
	}
	return lines
}

func verify(lines [][]byte) error {
	c := NewChain()
	for _, l := range lines {
		if _, err := c.Next(l); err != nil {
			return err
		}
	}
	return nil
}

func TestGolden(t *testing.T) {
	lines := chainOf(t, sample())
	got := append(bytes.Join(lines, []byte("\n")), '\n')
	path := "../../../spec/examples/journal.jsonl"
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("golden journal changed; run with -update if intended")
	}
	if err := verify(bytes.Split(bytes.TrimSuffix(want, []byte("\n")), []byte("\n"))); err != nil {
		t.Fatal(err)
	}
}

func TestDecodeAs(t *testing.T) {
	lines := chainOf(t, sample())
	var d Decision
	if err := DecodeAs(lines[2], &d); err != nil || d.Object != "run-tests" || d.Actor.Agent != "deploy-bot" {
		t.Fatalf("%v %+v", err, d)
	}
	if err := DecodeAs(lines[2], &Outcome{}); !errors.Is(err, ErrKind) {
		t.Fatalf("wrong kind accepted: %v", err)
	}
}

func TestChainRefuses(t *testing.T) {
	good := chainOf(t, sample())
	cases := map[string]struct {
		edit func([][]byte) [][]byte
		want error
		line int64
	}{
		"changed byte": {func(l [][]byte) [][]byte {
			l[2] = bytes.Replace(l[2], []byte("run-tests"), []byte("run-tesTs"), 1)
			return l
		}, ErrHash, 3},
		"removed line": {func(l [][]byte) [][]byte { return append(l[:1], l[2:]...) }, ErrSeq, 2},
		"swapped":      {func(l [][]byte) [][]byte { l[1], l[2] = l[2], l[1]; return l }, ErrSeq, 2},
		"unknown member": {func(l [][]byte) [][]byte {
			l[3] = bytes.Replace(l[3], []byte(`"attempt"`), []byte(`"argh":1,"attempt"`), 1)
			return l
		}, ErrMembers, 4},
		"not canonical": {func(l [][]byte) [][]byte { l[0] = append([]byte(" "), l[0]...); return l }, ErrNotCanonical, 1},
		"case folded":   {func(l [][]byte) [][]byte { l[3] = bytes.Replace(l[3], []byte(`"ms"`), []byte(`"MS"`), 1); return l }, ErrNotCanonical, 4},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			lines := c.edit(append([][]byte{}, good...))
			err := verify(lines)
			var le *LineError
			if !errors.Is(err, c.want) || !errors.As(err, &le) || le.Line != c.line {
				t.Fatalf("got %v, want %v at line %d", err, c.want, c.line)
			}
		})
	}
}

func TestWrongPrev(t *testing.T) {
	first, _ := Seal(&Gap{Missed: 1, From: "a", To: "b"}, 0, Genesis, t0)
	second, _ := Seal(&Gap{Missed: 1, From: "a", To: "b"}, 1, HashOf([]byte("other")), t0)
	if err := verify([][]byte{first, second}); !errors.Is(err, ErrPrev) {
		t.Fatalf("got %v", err)
	}
}

func TestPropertyAnyByteChangeFails(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 300; i++ {
		var recs []Record
		for j := 0; j < 1+r.IntN(6); j++ {
			recs = append(recs, &Outcome{Attempt: "a", Status: "ok", HTTP: r.IntN(600), MS: r.Int64N(1000)})
		}
		lines := chainOf(t, recs)
		if err := verify(lines); err != nil {
			t.Fatal(err)
		}
		li := r.IntN(len(lines))
		pos := r.IntN(len(lines[li]))
		mutated := append([]byte{}, lines[li]...)
		mutated[pos] ^= byte(1 + r.IntN(255))
		lines[li] = mutated
		if verify(lines) == nil {
			t.Fatalf("changed byte %d of line %d still verifies: %s", pos, li, mutated)
		}
	}
}

func stopSample() *Stop {
	return &Stop{Attempt: "00112233445566aa", Action: Stopped, Cause: CausePatch, Source: HashOf([]byte("p")), Rules: HashOf([]byte("v1")),
		Rule: "aabbccddeeff/0", Reason: "denied_by_rule", Withdrawn: Time(t0), At: Time(t0.Add(4 * time.Millisecond)), MS: 4,
		Connection: ConnClosed, Cancel: CancelSent, Answer: AnswerPartial, Messages: 3}
}

func TestEachKindHasOneSchema(t *testing.T) {
	stop, err := Seal(stopSample(), 0, Genesis, t0)
	if err != nil || !bytes.Contains(stop, []byte(`"schema":2`)) {
		t.Fatalf("%v %s", err, stop)
	}
	gap, _ := Seal(&Gap{Missed: 1, From: "a", To: "b"}, 0, Genesis, t0)
	if !bytes.Contains(gap, []byte(`"schema":1`)) {
		t.Fatalf("a schema 1 kind changed its schema: %s", gap)
	}
	for name, line := range map[string][]byte{
		"a stop as schema 1": bytes.Replace(stop, []byte(`"schema":2`), []byte(`"schema":1`), 1),
		"a gap as schema 2":  bytes.Replace(gap, []byte(`"schema":1`), []byte(`"schema":2`), 1),
	} {
		if _, err := Decode(line); !errors.Is(err, ErrMembers) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestChangedOrRemovedStopIsCaught(t *testing.T) {
	good := chainOf(t, []Record{&Gap{Missed: 1, From: "a", To: "b"}, stopSample(), &Outcome{Attempt: "00112233445566aa", Status: "unknown"}})
	if err := verify(good); err != nil {
		t.Fatal(err)
	}
	changed := append([][]byte{}, good...)
	changed[1] = bytes.Replace(changed[1], []byte(`"cancel":"sent"`), []byte(`"cancel":"failed"`), 1)
	if err := verify(changed); !errors.Is(err, ErrHash) {
		t.Errorf("changed stop: %v", err)
	}
	if err := verify([][]byte{good[0], good[2]}); !errors.Is(err, ErrSeq) {
		t.Errorf("removed stop: %v", err)
	}
}
