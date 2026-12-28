// Package pg stores the journal and proposals in PostgreSQL.
package pg

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

//go:embed schema.sql
var schema string

// journalLock is the advisory lock id that makes appends single-writer
// across every doorward instance on one database.
const journalLock = 0x646f6f72

var ErrNotFound = fmt.Errorf("pg: %w", journal.ErrNotFound)

type DB struct {
	pool *pgxpool.Pool
	// urgent has connections that no agent can keep busy.
	urgent *DB
}

// urgentConns is more than its users take at once: the rule set, the
// security events and the stop records, each one at a time.
const urgentConns = 4

// Open connects and creates the tables if they are missing.
func Open(ctx context.Context, dsn string) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	own := cfg.Copy()
	own.MaxConns, own.MinConns, own.MinIdleConns = urgentConns, 1, 0
	urgent, err := pgxpool.NewWithConfig(ctx, own)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("pg: %w", err)
	}
	db := &DB{pool: pool, urgent: &DB{pool: urgent}}
	if err := db.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// Probe connects, creates nothing, and reports whether the tables exist.
func Probe(ctx context.Context, dsn string) (bool, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return false, fmt.Errorf("pg: %w", err)
	}
	defer pool.Close()
	ok, err := (&DB{pool: pool}).ready(ctx)
	if err != nil {
		return false, fmt.Errorf("pg: %w", err)
	}
	return ok, nil
}

// Urgent is the same journal over connections of its own, for what a
// withdrawal needs: however many calls wait to be recorded, it does not
// wait behind them (W-3).
func (db *DB) Urgent() *DB { return db.urgent }

// ready reports whether every table and trigger exists, so a database in
// use never sees DDL: a trigger change takes a lock that conflicts with
// appends.
func (db *DB) ready(ctx context.Context) (bool, error) {
	var n int
	err := db.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM pg_trigger WHERE tgrelid = to_regclass('doorward_journal')
			AND tgname IN ('doorward_journal_no_change', 'doorward_journal_no_truncate'))
		+ (CASE WHEN to_regclass('doorward_proposals') IS NULL THEN 0 ELSE 1 END)`).Scan(&n)
	return n == 3, err
}

func (db *DB) migrate(ctx context.Context) error {
	if ok, err := db.ready(ctx); err != nil || ok {
		return err
	}
	tx, err := db.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("pg: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", journalLock+1); err != nil {
		return fmt.Errorf("pg: schema lock: %w", err)
	}
	if _, err := tx.Exec(ctx, schema); err != nil {
		return fmt.Errorf("pg: schema: %w", err)
	}
	return tx.Commit(ctx)
}

func (db *DB) Close() {
	db.pool.Close()
	if db.urgent != nil {
		db.urgent.Close()
	}
}

// Reset gives up the connections made so far. When one of them hangs, as
// after a failover, so may all the others.
func (db *DB) Reset() { db.pool.Reset() }

func (db *DB) Ping(ctx context.Context) error { return db.pool.Ping(ctx) }

func (db *DB) Append(ctx context.Context, seal func(lastSeq int64, lastHash string) ([]byte, error)) error {
	return db.AppendUnless(ctx, nil, 0, seal)
}

// AppendUnless appends under the journal lock, unless a record of kinds
// was appended after seq after; kinds empty means no condition.
func (db *DB) AppendUnless(ctx context.Context, kinds []string, after int64, seal func(lastSeq int64, lastHash string) ([]byte, error)) error {
	return db.append(ctx, kinds, after, func(lastSeq int64, lastHash string) ([][]byte, error) {
		line, err := seal(lastSeq, lastHash)
		return [][]byte{line}, err
	})
}

// AppendAll appends every line seal gives, or none.
func (db *DB) AppendAll(ctx context.Context, seal func(lastSeq int64, lastHash string) ([][]byte, error)) error {
	return db.append(ctx, nil, 0, seal)
}

func (db *DB) append(ctx context.Context, kinds []string, after int64, seal func(lastSeq int64, lastHash string) ([][]byte, error)) error {
	tx, err := db.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("pg: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", journalLock); err != nil {
		return fmt.Errorf("pg: lock: %w", err)
	}
	if len(kinds) > 0 {
		var newer bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM doorward_journal WHERE seq > $1 AND kind = ANY($2))", after, kinds).Scan(&newer); err != nil {
			return fmt.Errorf("pg: condition: %w", err)
		}
		if newer {
			return journal.ErrConflict
		}
	}
	seq, hash := int64(0), record.Genesis
	err = tx.QueryRow(ctx, "SELECT seq, hash FROM doorward_journal ORDER BY seq DESC LIMIT 1").Scan(&seq, &hash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("pg: last: %w", err)
	}
	lines, err := seal(seq, hash)
	if err != nil {
		return err
	}
	inserts := &pgx.Batch{}
	for _, line := range lines {
		h, err := record.Decode(line)
		if err != nil {
			return err
		}
		inserts.Queue("INSERT INTO doorward_journal (seq, kind, hash, line) VALUES ($1, $2, $3, $4)", h.Seq, h.Kind, h.Hash, string(line))
	}
	if err := tx.SendBatch(ctx, inserts).Close(); err != nil {
		return fmt.Errorf("pg: insert: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("pg: commit: %w", err)
	}
	return nil
}

const scanBatch = 1000

func (db *DB) Scan(ctx context.Context, after int64, kinds []string, fn func(line []byte) error) error {
	for {
		rows, err := db.pool.Query(ctx,
			`SELECT seq, line FROM doorward_journal
			 WHERE seq > $1 AND (coalesce(cardinality($2::text[]), 0) = 0 OR kind = ANY($2))
			 ORDER BY seq LIMIT $3`, after, kinds, scanBatch)
		if err != nil {
			return fmt.Errorf("pg: scan: %w", err)
		}
		n := 0
		var lines [][]byte
		for rows.Next() {
			var line string
			if err := rows.Scan(&after, &line); err != nil {
				rows.Close()
				return fmt.Errorf("pg: scan: %w", err)
			}
			lines = append(lines, []byte(line))
			n++
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("pg: scan: %w", err)
		}
		for _, l := range lines {
			if err := fn(l); err != nil {
				return err
			}
		}
		if n < scanBatch {
			return nil
		}
	}
}

func (db *DB) Get(ctx context.Context, seq int64) ([]byte, error) {
	var line string
	err := db.pool.QueryRow(ctx, "SELECT line FROM doorward_journal WHERE seq = $1", seq).Scan(&line)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("pg: get: %w", err)
	}
	return []byte(line), nil
}
