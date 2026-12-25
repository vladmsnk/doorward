package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode"

	"github.com/vladmsnk/doorward/internal/app/audit"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// notShown stands under every report (W-5).
const notShown = "Not shown here: whether a tool server stopped working. It may ignore a closed connection and a cancel message."

func withdrawal(ctx context.Context, a *app, seq string, out io.Writer) error {
	aud := audit.New(a.j, a.cat, a.rules, a.db.Proposals(), nil, now)
	if seq == "" {
		list, err := aud.Withdrawals(ctx)
		if err != nil {
			return err
		}
		t := newTable(out, "record", "accepted", "by", "what", "stopped", "last after", "would have stopped")
		for _, w := range list {
			t.row(num(w.Seq), w.At, w.By, w.What, strconv.Itoa(len(w.Stopped)), ms(w.LastMS()), strconv.Itoa(len(w.WouldStop)))
		}
		return t.Flush()
	}
	n, err := strconv.ParseInt(seq, 10, 64)
	if err != nil {
		return errors.New("withdrawal: name a record by its number")
	}
	w, err := aud.Withdrawal(ctx, n)
	if err != nil {
		return err
	}
	return writeWithdrawal(out, w)
}

func writeWithdrawal(out io.Writer, w audit.Withdrawal) error {
	fmt.Fprintf(out, "Withdrawal, record %d\n%s, by %s, accepted at %s\n", w.Seq, plain(w.What), plain(w.By), w.At)
	if w.Note != "" {
		fmt.Fprintf(out, "Note: %s\n", plain(w.Note))
	}
	if len(w.Stopped) > 0 {
		fmt.Fprintf(out, "%d stopped, the last %s after the withdrawal\n", len(w.Stopped), ms(w.LastMS()))
	} else {
		fmt.Fprintln(out, "No request was recorded as stopped by it.")
	}
	for _, x := range []struct {
		title string
		list  []audit.Affected
	}{
		{"Would have stopped (server in observe mode)", w.WouldStop},
		{"Stopped", w.Stopped},
		{"Running then and not stopped, by the same agents or person", w.WentOn},
		{"Let in after it, by the same agents or person: by an instance that had not heard of it, or with a newer token", w.LetIn},
		{"No stop and no end recorded, by the same agents or person", w.Unclear},
		{"Finished in the hour before, by the same agents or person", w.Finished},
	} {
		if len(x.list) == 0 {
			continue
		}
		fmt.Fprintf(out, "\n%s\n", x.title)
		t := newTable(out, "decision", "started", "agent", "for", "server", "operation", "object", "result")
		for _, c := range x.list {
			t.row(num(c.Seq), c.TS, c.Actor.Agent, c.Actor.Principal, c.Server, c.Op, c.Object, result(c))
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "\n%s\n", notShown)
	return nil
}

func result(c audit.Affected) string {
	if s := c.Stop; s != nil {
		what := "stopped"
		if s.Action == record.WouldStop {
			what = "would have stopped"
		}
		return fmt.Sprintf("%s after %s, record %d; connection %s, cancel %s, answer %s", what, ms(s.MS), s.Seq, s.Connection, s.Cancel, s.Answer)
	}
	if c.Outcome != nil {
		return c.Outcome.Status + " at " + c.Outcome.TS
	}
	return "no end recorded"
}

type table struct{ *tabwriter.Writer }

func newTable(out io.Writer, heads ...string) table {
	t := table{tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)}
	t.row(heads...)
	return t
}

func (t table) row(cells ...string) {
	for i, c := range cells {
		if cells[i] = plain(c); c == "" {
			cells[i] = "-"
		}
	}
	fmt.Fprintln(t, strings.Join(cells, "\t"))
}

// plain keeps what an agent or a server named from controlling the
// terminal (P-3).
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}

func num(n int64) string {
	if n == 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

func ms(n int64) string { return strconv.FormatInt(n, 10) + " ms" }
