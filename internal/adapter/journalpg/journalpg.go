// Package journalpg keeps the journal in PostgreSQL. The rules are in
// spec/journal.md.
package journalpg

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vladmsnk/doorward/internal/app/audit"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

//go:embed schema.sql
var schema string

// lockKey names the advisory lock that makes appends, and the creation of
// the schema, one at a time across every doorward on the database.
const lockKey int64 = 0x646f6f7277617264 // "doorward"

type Journal struct {
	pool *pgxpool.Pool
}

// Open connects, creates the journal table if the database has none, and
// checks every record of the journal. It fails if any does not verify.
func Open(ctx context.Context, databaseURL string) (*Journal, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, errors.New("the database URL is not valid")
	}
	j := &Journal{pool: pool}
	if err := j.requireUTF8(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	if err := j.createSchema(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	if _, _, err := j.Verify(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return j, nil
}

func (j *Journal) Close() { j.pool.Close() }

// In any other encoding the database refuses text it cannot hold, so an
// agent could choose a name that keeps its call out of the journal.
func (j *Journal) requireUTF8(ctx context.Context) error {
	var encoding string
	if err := j.pool.QueryRow(ctx, "SHOW server_encoding").Scan(&encoding); err != nil {
		return err
	}
	if encoding != "UTF8" {
		return fmt.Errorf("the database's encoding is %s; the journal needs UTF8", encoding)
	}
	return nil
}

func (j *Journal) createSchema(ctx context.Context) error {
	return pgx.BeginFunc(ctx, j.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", lockKey); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT to_regclass('doorward_journal') IS NOT NULL").Scan(&exists); err != nil || exists {
			return err
		}
		_, err := tx.Exec(ctx, schema)
		return err
	})
}

// Append seals r as the next record and returns once it is committed.
func (j *Journal) Append(ctx context.Context, r record.Record) error {
	return pgx.BeginFunc(ctx, j.pool, func(tx pgx.Tx) error {
		// The head must not move between reading it and inserting after it.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", lockKey); err != nil {
			return err
		}
		head, err := headOf(ctx, tx)
		if err != nil {
			return err
		}
		line, err := record.Seal(r, head)
		if err != nil {
			return err
		}
		link := record.LinkOf(r)
		_, err = tx.Exec(ctx, "INSERT INTO doorward_journal (seq, hash, line) VALUES ($1, $2, $3)", link.Seq, string(link.Hash), string(line))
		return err
	})
}

func headOf(ctx context.Context, tx pgx.Tx) (*record.Link, error) {
	var link record.Link
	var hash string
	err := tx.QueryRow(ctx, "SELECT seq, hash FROM doorward_journal ORDER BY seq DESC LIMIT 1").Scan(&link.Seq, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	link.Hash = record.Digest(hash)
	return &link, err
}

// Verify checks every record against the one before it, and each row's
// seq and hash against its line. It returns how many records the journal
// holds and its head.
func (j *Journal) Verify(ctx context.Context) (int, *record.Link, error) {
	var chain journal.Chain
	err := j.Lines(ctx, -1, func(seq uint64, hash string, line []byte) error {
		if err := chain.Add(line); err != nil {
			return fmt.Errorf("record %d: %w", seq, err)
		}
		if head := chain.Head(); head.Seq != seq || string(head.Hash) != hash {
			return fmt.Errorf("record %d: %w", seq, ErrRowMismatch)
		}
		return nil
	})
	return chain.Count(), chain.Head(), err
}

var ErrRowMismatch = errors.New("the row's seq or hash is not its line's")

// Lines hands every record with a seq above after to visit, in order.
func (j *Journal) Lines(ctx context.Context, after int64, visit func(seq uint64, hash string, line []byte) error) error {
	rows, err := j.pool.Query(ctx, "SELECT seq, hash, line FROM doorward_journal WHERE seq > $1 ORDER BY seq", after)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			seq  uint64
			hash string
			line []byte
		)
		if err := rows.Scan(&seq, &hash, &line); err != nil {
			return err
		}
		if err := visit(seq, hash, line); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Calls returns decision records, newest first, with a seq below before;
// before 0 starts at the newest.
func (j *Journal) Calls(ctx context.Context, before uint64, limit int) ([][]byte, error) {
	rows, err := j.pool.Query(ctx,
		`SELECT line FROM doorward_journal WHERE kind = 'call.decision' AND ($1 = 0 OR seq < $1) ORDER BY seq DESC LIMIT $2`,
		before, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) ([]byte, error) {
		var line []byte
		err := row.Scan(&line)
		return line, err
	})
}

// Record returns one record's line, or audit.ErrNotFound.
func (j *Journal) Record(ctx context.Context, seq uint64) ([]byte, error) {
	var line []byte
	err := j.pool.QueryRow(ctx, "SELECT line FROM doorward_journal WHERE seq = $1", seq).Scan(&line)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, audit.ErrNotFound
	}
	return line, err
}
