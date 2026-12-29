// Package memstore is an in-memory journal store for tests and for
// running doorward without a database.
package memstore

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

var ErrNotFound = fmt.Errorf("memstore: %w", journal.ErrNotFound)

type Store struct {
	mu    sync.Mutex
	lines [][]byte
	kinds []string
	// Fail, when set, makes every append return it.
	Fail error
}

// Break sets Fail while other goroutines append.
func (s *Store) Break(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Fail = err
}

func (s *Store) Append(_ context.Context, seal func(int64, string) ([]byte, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendLocked(seal)
}

// AppendUnless appends unless a record of kinds lies after seq after.
func (s *Store) AppendUnless(_ context.Context, kinds []string, after int64, seal func(int64, string) ([]byte, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := after; i < int64(len(s.kinds)); i++ {
		if slices.Contains(kinds, s.kinds[i]) {
			return journal.ErrConflict
		}
	}
	return s.appendLocked(seal)
}

// AppendAll appends every line seal gives, or none.
func (s *Store) AppendAll(_ context.Context, seal func(int64, string) ([][]byte, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendAllLocked(seal)
}

func (s *Store) appendLocked(seal func(int64, string) ([]byte, error)) error {
	return s.appendAllLocked(func(seq int64, hash string) ([][]byte, error) {
		line, err := seal(seq, hash)
		return [][]byte{line}, err
	})
}

func (s *Store) appendAllLocked(seal func(int64, string) ([][]byte, error)) error {
	if s.Fail != nil {
		return s.Fail
	}
	seq, hash := int64(len(s.lines)), record.Genesis
	if seq > 0 {
		h, _ := record.Decode(s.lines[seq-1])
		hash = h.Hash
	}
	lines, err := seal(seq, hash)
	if err != nil {
		return err
	}
	var kinds []string
	for _, line := range lines {
		h, err := record.Decode(line)
		if err != nil {
			return err
		}
		kinds = append(kinds, h.Kind)
	}
	s.lines, s.kinds = append(s.lines, lines...), append(s.kinds, kinds...)
	return nil
}

func (s *Store) Scan(_ context.Context, after int64, kinds []string, fn func([]byte) error) error {
	s.mu.Lock()
	var lines [][]byte
	for i := after; i < int64(len(s.lines)); i++ {
		if len(kinds) == 0 || slices.Contains(kinds, s.kinds[i]) {
			lines = append(lines, s.lines[i])
		}
	}
	s.mu.Unlock()
	for _, l := range lines {
		if err := fn(l); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Get(_ context.Context, seq int64) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if seq < 1 || seq > int64(len(s.lines)) {
		return nil, ErrNotFound
	}
	return s.lines[seq-1], nil
}

func (s *Store) Ping(context.Context) error { return s.Fail }

// Lines returns a copy of every line.
func (s *Store) Lines() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.lines)
}
