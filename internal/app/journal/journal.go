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

// Chain checks records one after another. Its zero value expects the
// first record of a journal.
type Chain struct {
	head  *record.Link
	count int
}

// Add checks line against the record before it. A line that fails leaves
// the chain where it was.
func (c *Chain) Add(line []byte) error {
	link, err := record.Check(line, c.head)
	if err != nil {
		return err
	}
	c.head, c.count = &link, c.count+1
	return nil
}

// Head is the last record that passed, or nil.
func (c *Chain) Head() *record.Link { return c.head }

// Count is how many records passed.
func (c *Chain) Count() int { return c.count }

// Walk checks every line of a journal export against the one before it
// and hands each line that passed to visit, which may be nil. It stops at
// the first line that fails and names it. It returns how many records
// passed and the last of them.
func Walk(r io.Reader, visit func(line []byte) error) (int, *record.Link, error) {
	var chain Chain
	for reader := bufio.NewReader(r); ; {
		line, err := reader.ReadBytes('\n')
		switch {
		case errors.Is(err, io.EOF) && len(line) == 0:
			return chain.Count(), chain.Head(), nil
		case errors.Is(err, io.EOF):
			err = ErrIncomplete
		case err == nil:
			err = step(&chain, line[:len(line)-1], visit)
		}
		if err != nil {
			return chain.Count(), chain.Head(), fmt.Errorf("line %d: %w", chain.Count()+1, err)
		}
	}
}

// step advances the chain only if the line passes and visit accepts it.
func step(chain *Chain, line []byte, visit func(line []byte) error) error {
	next := *chain
	if err := next.Add(line); err != nil {
		return err
	}
	if visit != nil {
		if err := visit(line); err != nil {
			return err
		}
	}
	*chain = next
	return nil
}
