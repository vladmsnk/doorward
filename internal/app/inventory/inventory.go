// Package inventory builds the first report a reviewer asks for: which
// agents, acting for whom, called which tools, how often.
package inventory

import (
	"cmp"
	"encoding/json"
	"slices"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

type Report struct {
	// Calls counts the attempts, readable or not.
	Calls      int
	Unreadable int
	First      time.Time
	Last       time.Time
	Rows       []Row
}

// Row is one actor calling one thing. An empty text means unknown.
type Row struct {
	Agent      string
	Principal  string
	OnBehalfOf string
	Grade      record.Grade
	Server     string
	Method     string
	Tool       string
	Calls      int
	FirstSeen  time.Time
	LastSeen   time.Time
}

type key struct {
	agent, principal, onBehalfOf string
	grade                        record.Grade
	server, method, tool         string
}

// Builder counts calls as records are handed to it. The caller checks
// each record's place in the chain first: a builder counts what it is
// given.
type Builder struct {
	report Report
	rows   map[key]*Row
}

// Add takes one journal line. Records that are not decisions are skipped.
func (b *Builder) Add(line []byte) error {
	var kind struct {
		Kind record.Kind `json:"kind"`
	}
	if err := json.Unmarshal(line, &kind); err != nil || kind.Kind != record.KindDecision {
		return err
	}
	var d record.Decision
	if err := json.Unmarshal(line, &d); err != nil {
		return err
	}
	b.count(&d)
	return nil
}

// Report returns what was counted so far, in a fixed order.
func (b *Builder) Report() Report {
	report := b.report
	report.Rows = make([]Row, 0, len(b.rows))
	for _, row := range b.rows {
		report.Rows = append(report.Rows, *row)
	}
	slices.SortFunc(report.Rows, func(a, b Row) int {
		return cmp.Or(
			cmp.Compare(a.Agent, b.Agent), cmp.Compare(a.Principal, b.Principal), cmp.Compare(a.OnBehalfOf, b.OnBehalfOf),
			cmp.Compare(a.Grade, b.Grade), cmp.Compare(a.Server, b.Server), cmp.Compare(a.Method, b.Method), cmp.Compare(a.Tool, b.Tool),
		)
	})
	return report
}

func (b *Builder) count(d *record.Decision) {
	r := &b.report
	at := time.Time(d.TS)
	if r.Calls == 0 || at.Before(r.First) {
		r.First = at
	}
	if at.After(r.Last) {
		r.Last = at
	}
	r.Calls++
	if d.Request.Parse == record.ParseUnparsed {
		r.Unreadable++
	}
	k := key{d.Actor.Agent, d.Actor.Principal, d.Actor.OnBehalfOf, d.Actor.Grade, d.Target.Server, d.Request.Method, d.Target.Tool}
	if b.rows == nil {
		b.rows = map[key]*Row{}
	}
	row := b.rows[k]
	if row == nil {
		row = &Row{
			Agent: k.agent, Principal: k.principal, OnBehalfOf: k.onBehalfOf, Grade: k.grade,
			Server: k.server, Method: k.method, Tool: k.tool, FirstSeen: at, LastSeen: at,
		}
		b.rows[k] = row
	}
	row.Calls++
	if at.Before(row.FirstSeen) {
		row.FirstSeen = at
	}
	if at.After(row.LastSeen) {
		row.LastSeen = at
	}
}
