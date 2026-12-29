package gateway

import (
	"context"
	"errors"

	"github.com/vladmsnk/doorward/internal/app/lookup"
	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/policy"
)

var (
	errNoAsker   = errors.New("gateway: nothing to look up with")
	errNotToRead = errors.New("gateway: a lookup may only use an operation confirmed as read")
)

// LookUpWith sets who asks a server where an object of a call belongs.
func (g *Gateway) LookUpWith(a lookup.Asker) { g.asker = a }

// finder answers the lookups of one call. known is false for a caller
// whose token did not verify: it must not make doorward call anything.
func (g *Gateway) finder(ctx context.Context, s *policy.State, server string, known bool) domcat.Finder {
	return func(l domcat.Lookup, value string) (string, bool, error) {
		if g.asker == nil || !known {
			return "", false, errNoAsker
		}
		c := domcat.InForce(g.cat.Tool(server, l.Tool), s.Confirmation(server, l.Tool))
		if c.TierOf(l.Variant(c)) != domcat.Read {
			return "", false, errNotToRead
		}
		return lookup.Find(ctx, g.asker, server, l, value)
	}
}
