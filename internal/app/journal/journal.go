// Package journal reads a journal export: JSON Lines, one record per line.
package journal

import (
	"bufio"
	"errors"
	"fmt"
	"io"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

var ErrIncomplete = errors.New("the last line is incomplete")

// Walk checks every line of a journal against the one before it and hands
// each line that passed to visit, which may be nil. It stops at the first
// line that fails and names it. It returns how many records passed and the
// last of them.
func Walk(r io.Reader, visit func(line []byte) error) (int, *record.Link, error) {
	var (
		head  *record.Link
		count int
	)
	for reader := bufio.NewReader(r); ; {
		line, err := reader.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			if len(line) > 0 {
				return count, head, fmt.Errorf("line %d: %w", count+1, ErrIncomplete)
			}
			return count, head, nil
		}
		if err != nil {
			return count, head, err
		}
		line = line[:len(line)-1]
		link, err := record.Check(line, head)
		if err != nil {
			return count, head, fmt.Errorf("line %d: %w", count+1, err)
		}
		if visit != nil {
			if err := visit(line); err != nil {
				return count, head, fmt.Errorf("line %d: %w", count+1, err)
			}
		}
		head, count = &link, count+1
	}
}
