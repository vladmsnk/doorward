package record

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCheckAcceptsTheSpecJournal(t *testing.T) {
	var prev *Link
	for i, line := range specJournal(t) {
		link, err := Check(line, prev)
		if err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if link.Seq != uint64(i) {
			t.Errorf("line %d: seq %d", i, link.Seq)
		}
		prev = &link
	}
	if want := Digest("sha256:a8099b336de1f26440f80d8cbfc96bbb50f47c8fea98a52ad09fb657e5b22afa"); prev.Hash != want {
		t.Errorf("head %s, want %s", prev.Hash, want)
	}
}

func TestCheckIgnoresHowALineIsWritten(t *testing.T) {
	line := specJournal(t)[0]
	spaced := bytes.ReplaceAll(line, []byte(`,"`), []byte(` , "`))
	escaped := bytes.Replace(line, []byte(`"mode"`), []byte(`"\u006dode"`), 1)
	for _, variant := range [][]byte{spaced, escaped} {
		if bytes.Equal(variant, line) {
			t.Fatal("the variant does not differ")
		}
		if _, err := Check(variant, nil); err != nil {
			t.Errorf("%s: %v", variant, err)
		}
	}
}

func TestCheckRefuses(t *testing.T) {
	lines := specJournal(t)
	first, err := Check(lines[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	replace := func(line []byte, old, new string) []byte {
		if !bytes.Contains(line, []byte(old)) {
			t.Fatalf("%q is not in the line", old)
		}
		return bytes.Replace(line, []byte(old), []byte(new), 1)
	}
	hashOf := func(line []byte) string {
		_, rest, _ := strings.Cut(string(line), `"hash":"`)
		return rest[:len(ZeroDigest)]
	}

	tests := []struct {
		name string
		line []byte
		prev *Link
		want error
	}{
		{"changed amount hash", replace(lines[0], `"sha256_of_canonical":"sha256:7`, `"sha256_of_canonical":"sha256:8`), nil, ErrHashMismatch},
		{"changed actor", replace(lines[0], `alice@`, `mallory@`), nil, ErrHashMismatch},
		{"deny rewritten as allow", replace(replace(lines[0], `not_evaluated`, `deny`), `"enforced_decision":{"effect":"allow"}`, `"enforced_decision":{"effect":"deny"}`), nil, ErrHashMismatch},
		{"added member", replace(lines[0], `{"actor"`, `{"a":1,"actor"`), nil, ErrHashMismatch},
		{"removed member", replace(lines[0], `"mode":"observe",`, ``), nil, ErrHashMismatch},
		{"changed seq", replace(lines[1], `"seq":1`, `"seq":2`), &first, ErrHashMismatch},
		{"another record's hash", replace(lines[0], hashOf(lines[0]), hashOf(lines[1])), nil, ErrHashMismatch},

		{"second record first", lines[1], nil, ErrBrokenLink},
		{"first record twice", lines[0], &first, ErrBrokenLink},
		{"a record is missing", lines[1], &Link{Seq: 1, Hash: first.Hash}, ErrBrokenLink},
		{"previous record replaced", lines[1], &Link{Seq: 0, Hash: DigestOf([]byte("other"))}, ErrBrokenLink},

		{"empty line", nil, nil, ErrMalformed},
		{"not JSON", []byte(`{"seq":`), nil, ErrMalformed},
		{"an array", []byte(`[1,2]`), nil, ErrMalformed},
		{"null", []byte(`null`), nil, ErrMalformed},
		{"two records on one line", append(append([]byte{}, lines[0]...), lines[0]...), nil, ErrMalformed},
		{"no hash", replace(lines[0], `,"hash":"`+hashOf(lines[0])+`"`, ``), nil, ErrMalformed},
		{"no seq", replace(lines[0], `"seq":0,`, ``), nil, ErrMalformed},
		{"no prev_hash", replace(lines[0], `"prev_hash":"`+string(ZeroDigest)+`",`, ``), nil, ErrMalformed},
		{"seq as text", replace(lines[0], `"seq":0`, `"seq":"0"`), nil, ErrMalformed},
		{"negative seq", replace(lines[0], `"seq":0`, `"seq":-1`), nil, ErrMalformed},
		{"member names in another case", replace(lines[0], `"seq":0`, `"SEQ":0`), nil, ErrMalformed},
		{"hash in upper case", replace(lines[0], hashOf(lines[0]), strings.ToUpper(hashOf(lines[0]))), nil, ErrMalformed},
		{"shortened hash", replace(lines[0], hashOf(lines[0]), hashOf(lines[0])[:20]), nil, ErrMalformed},
		{"second hash member", replace(lines[0], `{"actor"`, `{"hash":"`+hashOf(lines[0])+`","actor"`), nil, ErrMalformed},
		{"second seq member", replace(lines[1], `"seq":1`, `"seq":1,"seq":1`), &first, ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			link, err := Check(tt.line, tt.prev)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error %v, want %v", err, tt.want)
			}
			if link != (Link{}) {
				t.Errorf("link %+v alongside an error", link)
			}
		})
	}
}

// Every single-byte change to a line is caught: the chain verifies only if
// it is unmodified (I-7).
func TestCheckCatchesEveryByteChange(t *testing.T) {
	lines := specJournal(t)
	first, err := Check(lines[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	prevs := []*Link{nil, &first}
	for n, line := range lines {
		for i := range line {
			for _, flip := range []byte{0x01, 0x20, 0x80} {
				changed := bytes.Clone(line)
				changed[i] ^= flip
				if _, err := Check(changed, prevs[n]); err == nil {
					t.Errorf("line %d, byte %d ^ %#x passes: %s", n, i, flip, changed)
				}
			}
		}
	}
}

func chain(t *testing.T, length int) [][]byte {
	t.Helper()
	start := time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)
	names := []string{"plain", "with \"quotes\" and \\", "<script>&amp;</script>", "línea\u2028nueva", "\u0000\u001f\U0001f600", ""}
	var (
		lines [][]byte
		prev  *Link
	)
	for i := range length {
		ts := Timestamp(start.Add(time.Duration(i) * time.Millisecond))
		var r Record
		switch i % 3 {
		case 0:
			r = &Decision{
				Header:           Header{TS: ts},
				Mode:             ModeObserve,
				AttemptID:        fmt.Sprintf("att_%d", i),
				Actor:            Actor{Agent: names[i%len(names)], Grade: GradeAsserted},
				Target:           Target{Server: "s", Tool: names[(i+1)%len(names)], OperationTier: TierUnreviewed},
				Request:          Request{Parse: ParseOK, Method: "tools/call", BodySHA256: DigestOf([]byte{byte(i)})},
				WouldDecision:    Verdict{Effect: EffectNotEvaluated},
				EnforcedDecision: Verdict{Effect: EffectAllow},
			}
		case 1:
			r = &Outcome{Header: Header{TS: ts}, AttemptID: fmt.Sprintf("att_%d", i-1), Forwarded: true, Result: Result{Status: StatusUnknown}}
		default:
			lost := uint64(i)
			r = &Gap{Header: Header{TS: ts}, FromTS: ts, ToTS: ts, Unrecorded: &lost, Reason: "journal_unavailable"}
		}
		line, err := Seal(r, prev)
		if err != nil {
			t.Fatal(err)
		}
		h := r.header()
		prev = &Link{Seq: h.Seq, Hash: h.Hash}
		lines = append(lines, line)
	}
	return lines
}

func verify(lines [][]byte) (int, error) {
	var prev *Link
	for i, line := range lines {
		link, err := Check(line, prev)
		if err != nil {
			return i, err
		}
		prev = &link
	}
	return -1, nil
}

func TestChain(t *testing.T) {
	lines := chain(t, 60)
	if i, err := verify(lines); err != nil {
		t.Fatalf("line %d: %v", i, err)
	}

	t.Run("a deleted line is found where it was", func(t *testing.T) {
		for _, gone := range []int{0, 1, 30, 58} {
			cut := append(append([][]byte{}, lines[:gone]...), lines[gone+1:]...)
			if i, err := verify(cut); !errors.Is(err, ErrBrokenLink) || i != gone {
				t.Errorf("without line %d: failure at %d (%v)", gone, i, err)
			}
		}
	})
	t.Run("two swapped lines are found at the first", func(t *testing.T) {
		for _, at := range []int{0, 29, 58} {
			swapped := append([][]byte{}, lines...)
			swapped[at], swapped[at+1] = swapped[at+1], swapped[at]
			if i, err := verify(swapped); !errors.Is(err, ErrBrokenLink) || i != at {
				t.Errorf("lines %d and %d swapped: failure at %d (%v)", at, at+1, i, err)
			}
		}
	})
	t.Run("a cut tail is not found without a checkpoint", func(t *testing.T) {
		if i, err := verify(lines[:40]); err != nil {
			t.Errorf("line %d: %v", i, err)
		}
	})
}

func FuzzCheck(f *testing.F) {
	data := []string{
		`{"hash":"sha256:0000000000000000000000000000000000000000000000000000000000000000","prev_hash":"sha256:0000000000000000000000000000000000000000000000000000000000000000","seq":0}`,
		`{"seq":1e3,"hash":1,"prev_hash":null}`,
		`[]`,
	}
	for _, seed := range data {
		f.Add([]byte(seed), uint64(0), false)
	}
	f.Fuzz(func(t *testing.T, line []byte, prevSeq uint64, hasPrev bool) {
		var prev *Link
		if hasPrev {
			prev = &Link{Seq: prevSeq, Hash: ZeroDigest}
		}
		link, err := Check(line, prev)
		if err != nil {
			if link != (Link{}) {
				t.Fatalf("link %+v alongside %v", link, err)
			}
			return
		}
		wantSeq, wantPrev := follows(prev)
		if link.Seq != wantSeq || !link.Hash.valid() || !bytes.Contains(line, []byte(wantPrev)) {
			t.Fatalf("accepted %q after %+v as %+v", line, prev, link)
		}
	})
}
