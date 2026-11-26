// Package catalog keeps the latest tool set each server described and
// records changes to it.
package catalog

import (
	"context"
	"sync"

	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type Catalog struct {
	j      *journal.Journal
	scanMu sync.Mutex
	mu     sync.RWMutex
	tools  map[string][]record.Tool
	// seqs holds the seq of the record each server's tools came from:
	// a record applies only over an older one, whichever path read it.
	seqs    map[string]int64
	lastSeq int64
}

// Load reads the latest catalog record of every server.
func Load(ctx context.Context, j *journal.Journal) (*Catalog, error) {
	c := &Catalog{j: j, tools: map[string][]record.Tool{}, seqs: map[string]int64{}}
	return c, c.Refresh(ctx)
}

// Refresh reads catalog records appended since the last read, also by
// other instances.
func (c *Catalog) Refresh(ctx context.Context) error {
	c.scanMu.Lock()
	defer c.scanMu.Unlock()
	c.mu.RLock()
	after := c.lastSeq
	c.mu.RUnlock()
	var recs []record.Catalog
	err := c.j.Scan(ctx, after, []string{record.KindCatalog}, func(line []byte) error {
		var r record.Catalog
		if err := record.DecodeAs(line, &r); err != nil {
			return err
		}
		recs = append(recs, r)
		return nil
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range recs {
		c.apply(r)
		c.lastSeq = max(c.lastSeq, r.Seq)
	}
	return err
}

func (c *Catalog) apply(r record.Catalog) {
	if r.Seq > c.seqs[r.Server] {
		c.tools[r.Server], c.seqs[r.Server] = r.Tools, r.Seq
	}
}

// Tool returns what a server last said about one tool, or nil.
func (c *Catalog) Tool(server, name string) *record.Tool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, t := range c.tools[server] {
		if t.Name == name {
			return &t
		}
	}
	return nil
}

// Tools returns a server's last tool set.
func (c *Catalog) Tools(server string) []record.Tool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]record.Tool(nil), c.tools[server]...)
}

// Servers returns every server with a tool set.
func (c *Catalog) Servers() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out []string
	for s := range c.tools {
		out = append(out, s)
	}
	return out
}

// Saw records a server's tool set when it differs from the last one. The
// append happens outside the lock, so lookups never wait on the journal;
// two instances seeing the same change may both record it.
func (c *Catalog) Saw(ctx context.Context, server string, tools []record.Tool) error {
	c.mu.RLock()
	unchanged := same(c.tools[server], tools)
	c.mu.RUnlock()
	if unchanged {
		return nil
	}
	rec := &record.Catalog{Server: server, Tools: tools}
	if err := c.j.Append(ctx, rec); err != nil {
		return err
	}
	c.mu.Lock()
	c.apply(*rec)
	c.mu.Unlock()
	return nil
}

func same(a, b []record.Tool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
