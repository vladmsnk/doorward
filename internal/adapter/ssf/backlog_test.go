package ssf

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/vladmsnk/doorward/internal/app/standing"
)

// An answer too long to take, asked for again as it was, would come the
// same way for ever, and no event behind it would ever be read.
func TestItAsksForFewerEventsWhenTheAnswerIsTooLong(t *testing.T) {
	p := newProvider(t)
	c := p.client()
	asked := func() int {
		var sent struct {
			Max int `json:"maxEvents"`
		}
		if err := json.Unmarshal([]byte(p.bodies[len(p.bodies)-1]), &sent); err != nil {
			t.Fatal(err)
		}
		return sent.Max
	}
	p.sets = `{"e1":"` + strings.Repeat("a", maxAnswer) + `"}`
	for _, want := range []int{1000, 500, 250} {
		if _, err := c.Poll(context.Background(), standing.Answers{}); err == nil || asked() != want {
			t.Fatalf("asked for %d, want %d: %v", asked(), want, err)
		}
	}
	// It stays small until nothing is left.
	for _, x := range []struct {
		sets string
		want int
	}{{`{"e1":"signed"}`, 125}, {`{}`, 125}, {`{}`, 1000}} {
		p.sets = x.sets
		if _, err := c.Poll(context.Background(), standing.Answers{}); err != nil || asked() != x.want {
			t.Fatalf("asked for %d, want %d: %v", asked(), x.want, err)
		}
	}
}
