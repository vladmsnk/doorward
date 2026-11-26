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
	j     *journal.Journal
	mu    sync.RWMutex
	tools map[string][]record.Tool
}

// Load reads the latest catalog record of every server.
func Load(ctx context.Context, j *journal.Journal) (*Catalog, error) {
	c := &Catalog{j: j, tools: map[string][]record.Tool{}}
	err := j.Scan(ctx, 0, []string{record.KindCatalog}, func(line []byte) error {
		var r record.Catalog
		if err := record.DecodeAs(line, &r); err != nil {
			return err
		}
		c.tools[r.Server] = r.Tools
		return nil
	})
	return c, err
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

// Saw records a server's tool set when it differs from the last one.
func (c *Catalog) Saw(ctx context.Context, server string, tools []record.Tool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if same(c.tools[server], tools) {
		return nil
	}
	if err := c.j.Append(ctx, &record.Catalog{Server: server, Tools: tools}); err != nil {
		return err
	}
	c.tools[server] = tools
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
