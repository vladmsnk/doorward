package llm

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"time"
)

// Drafter answers a whole conversation with JSON, for drafting how a new
// server is read (spec/adapt.md).
type Drafter struct {
	chat
	// Effort is how long a reasoning model may think, in the words of its
	// provider; empty for the provider's own choice.
	Effort string
	wait   time.Duration
}

func NewDrafter(baseURL, model, key string, hc *http.Client) *Drafter {
	return &Drafter{chat: newChat(baseURL, model, key, hc), wait: 2 * time.Second}
}

func (d *Drafter) Answer(ctx context.Context, system string, turns []string) (string, error) {
	options := map[string]any{"response_format": map[string]string{"type": "json_object"}, "max_tokens": answerTokens}
	if d.Effort != "" {
		options["reasoning_effort"] = d.Effort
	}
	var err error
	for wait := d.wait; ; wait *= 2 {
		var text string
		if text, err = d.converse(ctx, system, turns, options); err == nil && text != "" {
			return text, nil
		}
		// A model that thinks can use up the answer's room before it answers.
		options["max_tokens"] = 2 * answerTokens
		if wait > d.wait<<(tries-2) {
			return "", cmp.Or(err, errNothing)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(wait):
		}
	}
}

// tries is how often a question is put to a provider that is busy, cuts
// the answer short or gives none.
const (
	tries        = 5
	answerTokens = 16000
)

var errNothing = errors.New("llm: an empty answer")
