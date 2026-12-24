package standing

import (
	"context"
	"errors"

	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/domain/identity"
)

// Provider judges tokens by the two ways to hear from the identity
// provider. Either may be nil.
type Provider struct {
	Events *Events
	Tokens *Introspection
}

func (p Provider) Covered(c identity.Claims) (gateway.Withdrawn, bool) {
	if p.Events == nil {
		return gateway.Withdrawn{}, false
	}
	return p.Events.Covered(c)
}

// Standing asks both. That one of them does not know is the answer only
// if the other does not say the token was withdrawn.
func (p Provider) Standing(ctx context.Context, token string, c identity.Claims) error {
	var byEvents error
	if p.Events != nil {
		byEvents = p.Events.standing(c)
		if byEvents != nil && !errors.Is(byEvents, gateway.ErrProviderUnreachable) {
			return byEvents
		}
	}
	if p.Tokens != nil {
		if err := p.Tokens.Standing(ctx, token, c); err != nil {
			return err
		}
	}
	return byEvents
}
