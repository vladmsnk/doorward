package record

import (
	"errors"
	"fmt"
)

var (
	ErrSeq  = errors.New("record: seq is not the previous plus one")
	ErrPrev = errors.New("record: prev is not the previous hash")
)

// LineError names the position of a failed line, counted from 1.
type LineError struct {
	Line int64
	Err  error
}

func (e *LineError) Error() string { return fmt.Sprintf("line %d: %v", e.Line, e.Err) }
func (e *LineError) Unwrap() error { return e.Err }

// Chain checks lines in order, from the first record.
type Chain struct {
	lines int64
	seq   int64
	hash  string
}

func NewChain() *Chain { return &Chain{hash: Genesis} }

// Next checks one more line against the ones before it.
func (c *Chain) Next(line []byte) (Head, error) {
	c.lines++
	h, err := Decode(line)
	if err != nil {
		return h, &LineError{c.lines, err}
	}
	if h.Seq != c.seq+1 {
		return h, &LineError{c.lines, ErrSeq}
	}
	if h.Prev != c.hash {
		return h, &LineError{c.lines, ErrPrev}
	}
	c.seq, c.hash = h.Seq, h.Hash
	return h, nil
}

// Last returns the seq and hash of the last line checked.
func (c *Chain) Last() (int64, string) { return c.seq, c.hash }
