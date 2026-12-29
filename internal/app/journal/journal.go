// Package journal appends records to the store and checks the chain.
package journal

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Store keeps lines in order. Append calls seal with the last record's
// seq and hash while it holds the only right to append. AppendUnless does
// the same but fails with ErrConflict, appending nothing, when a record of
// one of kinds was appended after seq after.
type Store interface {
	Append(ctx context.Context, seal func(lastSeq int64, lastHash string) ([]byte, error)) error
	AppendUnless(ctx context.Context, kinds []string, after int64, seal func(lastSeq int64, lastHash string) ([]byte, error)) error
	// AppendAll appends every line seal gives, or none.
	AppendAll(ctx context.Context, seal func(lastSeq int64, lastHash string) ([][]byte, error)) error
	Scan(ctx context.Context, after int64, kinds []string, fn func(line []byte) error) error
	Get(ctx context.Context, seq int64) ([]byte, error)
}

type Journal struct {
	store Store
	now   func() time.Time
}

func New(store Store, now func() time.Time) *Journal {
	return &Journal{store: store, now: now}
}

// Append seals r after the last record and stores it. r's head holds the
// result.
func (j *Journal) Append(ctx context.Context, r record.Record) error {
	ts := j.now()
	return j.store.Append(ctx, func(lastSeq int64, lastHash string) ([]byte, error) {
		return record.Seal(r, lastSeq, lastHash, ts)
	})
}

// ErrConflict: a record AppendUnless guards against was appended first.
var ErrConflict = errors.New("journal: a newer record of that kind exists")

// AppendUnless appends r only if no record of kinds was appended after
// seq after.
func (j *Journal) AppendUnless(ctx context.Context, kinds []string, after int64, r record.Record) error {
	ts := j.now()
	return j.store.AppendUnless(ctx, kinds, after, func(lastSeq int64, lastHash string) ([]byte, error) {
		return record.Seal(r, lastSeq, lastHash, ts)
	})
}

// Late is a decision recorded after it was answered, and when it was made.
type Late struct {
	Decision *record.Decision
	At       time.Time
}

var errWritten = errors.New("journal: an earlier try may have written these")

// AppendLate appends decisions together, each with the time it was made.
// It may be called again with the same decisions after an error: a try
// whose answer was lost may have reached the journal, and none is written
// twice.
func (j *Journal) AppendLate(ctx context.Context, late []Late) error {
	tried := late[0].Decision.Head
	for {
		err := j.store.AppendAll(ctx, func(lastSeq int64, lastHash string) ([][]byte, error) {
			if tried.Hash != "" && lastSeq >= tried.Seq {
				return nil, errWritten
			}
			lines := make([][]byte, 0, len(late))
			for _, l := range late {
				line, err := record.Seal(l.Decision, lastSeq, lastHash, l.At)
				if err != nil {
					return nil, err
				}
				lines, lastSeq, lastHash = append(lines, line), l.Decision.Seq, l.Decision.Hash
			}
			return lines, nil
		})
		if !errors.Is(err, errWritten) {
			return err
		}
		line, err := j.store.Get(ctx, tried.Seq)
		if err != nil {
			return err
		}
		h, err := record.Decode(line)
		if err != nil || h.Hash == tried.Hash {
			return err
		}
		tried = record.Head{}
	}
}

// Scan passes each line after a seq, optionally only of some kinds.
func (j *Journal) Scan(ctx context.Context, after int64, kinds []string, fn func(line []byte) error) error {
	return j.store.Scan(ctx, after, kinds, fn)
}

// ErrNotFound: there is no record with that seq.
var ErrNotFound = errors.New("no such record")

func (j *Journal) Get(ctx context.Context, seq int64) ([]byte, error) {
	return j.store.Get(ctx, seq)
}

// Verify checks the whole chain from the first record and returns the
// number of records.
func (j *Journal) Verify(ctx context.Context) (int64, error) {
	c := record.NewChain()
	err := j.store.Scan(ctx, 0, nil, func(line []byte) error {
		_, err := c.Next(line)
		return err
	})
	n, _ := c.Last()
	return n, err
}

// Export writes every line, one per line.
func (j *Journal) Export(ctx context.Context, w io.Writer) error {
	return j.store.Scan(ctx, 0, nil, func(line []byte) error {
		if _, err := w.Write(line); err != nil {
			return err
		}
		_, err := w.Write([]byte{'\n'})
		return err
	})
}
