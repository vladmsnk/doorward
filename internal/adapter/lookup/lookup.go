// Package lookup asks MCP servers where an object of a call belongs, with
// doorward's own credential.
package lookup

import (
	"context"
	"errors"
	"net/http"

	"github.com/vladmsnk/doorward/internal/adapter/mcpclient"
)

// idle is how many sessions with a server are kept for the next lookup.
const idle = 8

type Server struct {
	URL, Authorization string
}

type Asker struct {
	servers map[string]Server
	hc      *http.Client
	free    map[string]chan *mcpclient.Client
}

func New(servers map[string]Server, hc *http.Client) *Asker {
	a := &Asker{servers: servers, hc: hc, free: map[string]chan *mcpclient.Client{}}
	for name := range servers {
		a.free[name] = make(chan *mcpclient.Client, idle)
	}
	return a
}

var errServer = errors.New("lookup: no such server")

// Ask calls one tool. A kept session the server has dropped fails once,
// so a new one is tried before the lookup counts as failed.
func (a *Asker) Ask(ctx context.Context, server, tool string, args map[string]string) (answer []byte, refused string, err error) {
	if _, ok := a.servers[server]; !ok {
		return nil, "", errServer
	}
	select {
	case c := <-a.free[server]:
		if answer, refused, err = c.Text(ctx, tool, args); err == nil {
			a.keep(server, c)
			return answer, refused, nil
		}
	default:
	}
	c := mcpclient.NewWith(a.servers[server].URL, "doorward-lookup", a.servers[server].Authorization, a.hc)
	if answer, refused, err = c.Text(ctx, tool, args); err != nil {
		return nil, "", err
	}
	a.keep(server, c)
	return answer, refused, nil
}

func (a *Asker) keep(server string, c *mcpclient.Client) {
	select {
	case a.free[server] <- c:
	default:
	}
}
