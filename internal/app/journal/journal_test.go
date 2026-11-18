package journal

import (
	"bytes"
	"errors"
	"os"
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
