// Package inventory builds the first report a reviewer asks for: which
// agents, acting for whom, called which tools, how often.
package inventory

import (
	"cmp"
	"encoding/json"
	"io"
	"slices"
	"time"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type Report struct {
	// Records counts every record of the journal; Calls only the
	// attempts, readable or not.
	Records    int
	Calls      int
	Unreadable int
	Head       record.Digest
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

// Build reads a journal export. It reports on nothing it could not
// verify: a journal whose chain does not hold gives an error naming the
// line, not a report.
func Build(export io.Reader) (Report, error) {
	var report Report
	rows := map[key]*Row{}
	count, head, err := journal.Walk(export, func(line []byte) error {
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
		report.add(rows, &d)
		return nil
	})
	if err != nil {
		return Report{}, err
	}
	report.Records = count
	if head != nil {
		report.Head = head.Hash
	}
	for _, row := range rows {
		report.Rows = append(report.Rows, *row)
	}
	slices.SortFunc(report.Rows, func(a, b Row) int {
		return cmp.Or(
			cmp.Compare(a.Agent, b.Agent), cmp.Compare(a.Principal, b.Principal), cmp.Compare(a.OnBehalfOf, b.OnBehalfOf),
			cmp.Compare(a.Grade, b.Grade), cmp.Compare(a.Server, b.Server), cmp.Compare(a.Method, b.Method), cmp.Compare(a.Tool, b.Tool),
		)
	})
	return report, nil
}

func (r *Report) add(rows map[key]*Row, d *record.Decision) {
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
	row := rows[k]
	if row == nil {
		row = &Row{
			Agent: k.agent, Principal: k.principal, OnBehalfOf: k.onBehalfOf, Grade: k.grade,
			Server: k.server, Method: k.method, Tool: k.tool, FirstSeen: at, LastSeen: at,
		}
		rows[k] = row
	}
	row.Calls++
	if at.Before(row.FirstSeen) {
		row.FirstSeen = at
	}
	if at.After(row.LastSeen) {
		row.LastSeen = at
	}
}
