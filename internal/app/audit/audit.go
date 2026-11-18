// Package audit is what a person reads of the journal: an overview, the
// calls, one record, an export, and a check of the whole chain.
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/app/inventory"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Store is the journal as it is read.
type Store interface {
	// Lines hands every record with a seq above after to visit, in order.
	Lines(ctx context.Context, after int64, visit func(seq uint64, hash string, line []byte) error) error
	// Calls returns decision records, newest first, with a seq below
	// before; before 0 starts at the newest.
	Calls(ctx context.Context, before uint64, limit int) ([][]byte, error)
	// Record returns one record's line, or ErrNotFound.
	Record(ctx context.Context, seq uint64) ([]byte, error)
}

var (
	ErrNotFound    = errors.New("no such record")
	ErrRowMismatch = errors.New("the stored seq or hash is not the record's")
)

// Service keeps a view of the journal that it has checked record by
// record. Each look brings the view up to date with the records written
// since, and checks those against the chain it already holds.
type Service struct {
	store Store
	now   func() time.Time

	mu        sync.Mutex
	chain     journal.Chain
	counted   inventory.Builder
	checkedAt time.Time
}

func New(store Store, now func() time.Time) *Service {
	return &Service{store: store, now: now}
}

// State is how much of the journal has been checked, and when.
type State struct {
	Records   int
	Head      record.Digest
	CheckedAt time.Time
}

type Overview struct {
	State
	inventory.Report
}

// Overview fails, and shows nothing, if a record written since the last
// look does not continue the chain.
func (s *Service) Overview(ctx context.Context) (Overview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	after := int64(-1)
	if head := s.chain.Head(); head != nil {
		after = int64(head.Seq) //nolint:gosec // a seq stays below 2^53
	}
	err := s.store.Lines(ctx, after, func(seq uint64, hash string, line []byte) error {
		if err := add(&s.chain, seq, hash, line); err != nil {
			return err
		}
		return s.counted.Add(line)
	})
	if err != nil {
		return Overview{}, err
	}
	s.checkedAt = s.now()
	return Overview{State: stateOf(&s.chain, s.checkedAt), Report: s.counted.Report()}, nil
}

// Verify checks the whole journal from its first record, trusting nothing
// checked before.
func (s *Service) Verify(ctx context.Context) (State, error) {
	var chain journal.Chain
	err := s.store.Lines(ctx, -1, func(seq uint64, hash string, line []byte) error {
		return add(&chain, seq, hash, line)
	})
	if err != nil {
		return State{}, err
	}
	return stateOf(&chain, s.now()), nil
}

func add(chain *journal.Chain, seq uint64, hash string, line []byte) error {
	if err := chain.Add(line); err != nil {
		return fmt.Errorf("record %d: %w", seq, err)
	}
	if head := chain.Head(); head.Seq != seq || string(head.Hash) != hash {
		return fmt.Errorf("record %d: %w", seq, ErrRowMismatch)
	}
	return nil
}

func stateOf(chain *journal.Chain, at time.Time) State {
	state := State{Records: chain.Count(), CheckedAt: at}
	if head := chain.Head(); head != nil {
		state.Head = head.Hash
	}
	return state
}

// Calls returns decision records, newest first.
func (s *Service) Calls(ctx context.Context, before uint64, limit int) ([]record.Decision, error) {
	lines, err := s.store.Calls(ctx, before, limit)
	if err != nil {
		return nil, err
	}
	calls := make([]record.Decision, len(lines))
	for i, line := range lines {
		if err := json.Unmarshal(line, &calls[i]); err != nil {
			return nil, err
		}
	}
	return calls, nil
}

// Record returns one record's line, indented for reading. The stored line
// is what was hashed; the indented text is for the eye only.
func (s *Service) Record(ctx context.Context, seq uint64) ([]byte, error) {
	line, err := s.store.Record(ctx, seq)
	if err != nil {
		return nil, err
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, line, "", "  "); err != nil {
		return nil, err
	}
	return pretty.Bytes(), nil
}

// Export writes the journal as JSON Lines, the form `doorward verify` and
// the independent verifier read.
func (s *Service) Export(ctx context.Context, w io.Writer) error {
	return s.store.Lines(ctx, -1, func(_ uint64, _ string, line []byte) error {
		if _, err := w.Write(line); err != nil {
			return err
		}
		_, err := w.Write([]byte{'\n'})
		return err
	})
}
