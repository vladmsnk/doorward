// Package journalfile keeps the journal in one append-only file. The rules
// are in spec/journal.md.
package journalfile

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

var (
	ErrLocked     = errors.New("another process is writing this journal")
	ErrIncomplete = errors.New("the last line is incomplete")
	ErrBroken     = errors.New("the journal stopped after a failed write")
)

type Journal struct {
	mu     sync.Mutex
	file   *os.File
	head   *record.Link
	broken error
}

// Open locks the file, creating it if needed, and checks every line of it.
func Open(path string) (*Journal, error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600) //nolint:gosec // the operator names the journal
	if err != nil {
		return nil, err
	}
	// The lock belongs to the open file and ends when it is closed.
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		return nil, ErrLocked
	}
	_, head, err := check(file)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return &Journal{file: file, head: head}, nil
}

// Append seals r as the next record and returns once its line is on disk.
func (j *Journal) Append(ctx context.Context, r record.Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.broken != nil {
		return j.broken
	}
	line, err := record.Seal(r, j.head)
	if err != nil {
		return err
	}
	if err := j.write(append(line, '\n')); err != nil {
		// The file may now end in half a line; nothing may follow it.
		j.broken = fmt.Errorf("%w: %w", ErrBroken, err)
		return j.broken
	}
	head := record.LinkOf(r)
	j.head = &head
	return nil
}

func (j *Journal) write(line []byte) error {
	if _, err := j.file.Write(line); err != nil {
		return err
	}
	return j.file.Sync()
}

func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.broken == nil {
		j.broken = os.ErrClosed
	}
	return j.file.Close()
}

// Verify checks a journal file without locking it and returns how many
// records it holds and its head.
func Verify(path string) (int, *record.Link, error) {
	file, err := os.Open(path) //nolint:gosec // the operator names the journal
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = file.Close() }()
	return check(file)
}

func check(r io.Reader) (int, *record.Link, error) {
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
		link, err := record.Check(line[:len(line)-1], head)
		if err != nil {
			return count, head, fmt.Errorf("line %d: %w", count+1, err)
		}
		head, count = &link, count+1
	}
}
