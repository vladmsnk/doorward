package journal

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

func TestWalk(t *testing.T) {
	data, err := os.ReadFile("../../../spec/examples/journal-v1.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var visited [][]byte
	count, head, err := Walk(bytes.NewReader(data), func(line []byte) error {
		visited = append(visited, bytes.Clone(line))
		return nil
	})
	if err != nil || count != 2 || head.Seq != 1 || len(visited) != 2 {
		t.Fatalf("count %d, head %+v, visited %d, error %v", count, head, len(visited), err)
	}
	if !bytes.Equal(bytes.Join(visited, []byte("\n")), bytes.TrimSuffix(data, []byte("\n"))) {
		t.Error("the visited lines are not the journal's lines")
	}

	stop := errors.New("stop")
	count, head, err = Walk(bytes.NewReader(data), func([]byte) error { return stop })
	if !errors.Is(err, stop) || count != 0 || head != nil {
		t.Errorf("count %d, head %+v, error %v", count, head, err)
	}

	tampered := bytes.Replace(data, []byte("alice"), []byte("carol"), 1)
	visits := 0
	_, _, err = Walk(bytes.NewReader(tampered), func([]byte) error { visits++; return nil })
	if !errors.Is(err, record.ErrHashMismatch) || visits != 0 {
		t.Errorf("a line that failed was visited: %d visits, error %v", visits, err)
	}

	if _, _, err := Walk(bytes.NewReader(data[:len(data)-1]), nil); !errors.Is(err, ErrIncomplete) {
		t.Errorf("error %v, want %v", err, ErrIncomplete)
	}
}

func lines(t *testing.T, count int) [][]byte {
	t.Helper()
	var (
		out  [][]byte
		prev *record.Link
	)
	for n := range count {
		gap := &record.Gap{Reason: fmt.Sprintf("test_%d", n)}
		line, err := record.Seal(gap, prev)
		if err != nil {
			t.Fatal(err)
		}
		link := record.LinkOf(gap)
		prev = &link
		out = append(out, append(line, '\n'))
	}
	return out
}

func TestWalkNamesTheFirstBadLine(t *testing.T) {
	tests := []struct {
		name     string
		change   func(l [][]byte) [][]byte
		wantLine string
		want     error
	}{
		{"changed last line", func(l [][]byte) [][]byte { l[4] = bytes.Replace(l[4], []byte("test_4"), []byte("test_9"), 1); return l }, "line 5", record.ErrHashMismatch},
		{"changed first line", func(l [][]byte) [][]byte { l[0] = bytes.Replace(l[0], []byte("test_0"), []byte("test_9"), 1); return l }, "line 1", record.ErrHashMismatch},
		{"deleted line", func(l [][]byte) [][]byte { return append(l[:2], l[3:]...) }, "line 3", record.ErrBrokenLink},
		{"swapped lines", func(l [][]byte) [][]byte { l[1], l[2] = l[2], l[1]; return l }, "line 2", record.ErrBrokenLink},
		{"deleted first line", func(l [][]byte) [][]byte { return l[1:] }, "line 1", record.ErrBrokenLink},
		{"blank line", func(l [][]byte) [][]byte { return append(l[:1], append([][]byte{[]byte("\n")}, l[1:]...)...) }, "line 2", record.ErrMalformed},
		{"incomplete last line", func(l [][]byte) [][]byte { l[4] = l[4][:len(l[4])/2]; return l }, "line 5", ErrIncomplete},
		{"last line without its newline", func(l [][]byte) [][]byte { l[4] = bytes.TrimSuffix(l[4], []byte("\n")); return l }, "line 5", ErrIncomplete},
		{"text after the last line", func(l [][]byte) [][]byte { return append(l, []byte("{")) }, "line 6", ErrIncomplete},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := bytes.Join(tt.change(lines(t, 5)), nil)
			_, _, err := Walk(bytes.NewReader(data), nil)
			if !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.wantLine) {
				t.Errorf("error %v, want %v at %s", err, tt.want, tt.wantLine)
			}
		})
	}
}

func TestChainKeepsItsPlaceAfterABadLine(t *testing.T) {
	l := lines(t, 3)
	var chain Chain
	for _, line := range [][]byte{l[0], l[2], l[1], l[2]} {
		_ = chain.Add(bytes.TrimSuffix(line, []byte("\n")))
	}
	if chain.Count() != 3 || chain.Head().Seq != 2 {
		t.Errorf("count %d, head %+v", chain.Count(), chain.Head())
	}
}
