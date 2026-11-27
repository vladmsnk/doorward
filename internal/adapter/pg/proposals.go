package pg

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/vladmsnk/doorward/internal/app/rules"
)

// Proposals stores proposals in the same database as the journal. They
// are not evidence: their status changes, and the journal records only
// what is accepted.
type Proposals struct{ db *DB }

func (db *DB) Proposals() *Proposals { return &Proposals{db: db} }

func (p *Proposals) Save(ctx context.Context, x rules.Proposal) error {
	_, err := p.db.pool.Exec(ctx, `INSERT INTO doorward_proposals (digest, created, payload, proposer, status, problems)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (digest) DO UPDATE SET status = EXCLUDED.status, problems = EXCLUDED.problems
		WHERE doorward_proposals.status <> 'accepted'`,
		x.Digest, x.Created, string(x.Payload), x.Proposer, x.Status, strings.Join(x.Problems, ","))
	if err != nil {
		return fmt.Errorf("pg: proposal: %w", err)
	}
	return nil
}

func (p *Proposals) Get(ctx context.Context, digest string) (rules.Proposal, error) {
	rows, err := p.db.pool.Query(ctx, `SELECT digest, created, payload, proposer, status, problems FROM doorward_proposals WHERE digest = $1`, digest)
	if err != nil {
		return rules.Proposal{}, fmt.Errorf("pg: proposal: %w", err)
	}
	list, err := collect(rows)
	if err != nil {
		return rules.Proposal{}, err
	}
	if len(list) == 0 {
		return rules.Proposal{}, ErrNotFound
	}
	return list[0], nil
}

func (p *Proposals) List(ctx context.Context) ([]rules.Proposal, error) {
	rows, err := p.db.pool.Query(ctx, `SELECT digest, created, payload, proposer, status, problems FROM doorward_proposals ORDER BY created DESC LIMIT 500`)
	if err != nil {
		return nil, fmt.Errorf("pg: proposals: %w", err)
	}
	return collect(rows)
}

func (p *Proposals) SetStatus(ctx context.Context, digest, status string) error {
	tag, err := p.db.pool.Exec(ctx, `UPDATE doorward_proposals SET status = $2 WHERE digest = $1`, digest, status)
	if err != nil {
		return fmt.Errorf("pg: proposal: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func collect(rows pgx.Rows) ([]rules.Proposal, error) {
	defer rows.Close()
	var out []rules.Proposal
	for rows.Next() {
		var x rules.Proposal
		var payload, problems string
		if err := rows.Scan(&x.Digest, &x.Created, &payload, &x.Proposer, &x.Status, &problems); err != nil {
			return nil, fmt.Errorf("pg: proposals: %w", err)
		}
		x.Payload = []byte(payload)
		if problems != "" {
			x.Problems = strings.Split(problems, ",")
		}
		out = append(out, x)
	}
	if err := rows.Err(); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("pg: proposals: %w", err)
	}
	return out, nil
}
