package gateway

import (
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/policy"
)

const (
	keptAgents = 1024
	keptFor    = 30 * time.Minute
	keptCalls  = 24
	keptAnswer = 16 << 10
	keptBytes  = 64 << 20

	shownBare       = 8
	shownArgs       = 500
	shownAnswer     = 1500
	shownAllAnswers = 4000
)

// history keeps the last calls of each agent, person and task in memory:
// it helps a model, and no rule depends on it.
type history struct {
	mu    sync.Mutex
	calls map[string]*kept
	size  int
}

type kept struct {
	last  time.Time
	calls []pastCall
}

type pastCall struct {
	EarlierCall
	attempt string
}

func (c pastCall) size() int { return len(c.Args) + len(c.Answer) }

func historyKey(c policy.Call, task string) string {
	return c.Agent + "\x00" + c.Person + "\x00" + task
}

func (h *history) add(key string, now time.Time, c pastCall) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.calls == nil {
		h.calls = map[string]*kept{}
	}
	if h.calls[key] == nil && len(h.calls) >= keptAgents {
		h.sweep(now)
	}
	k := h.calls[key]
	if k == nil {
		k = &kept{}
		h.calls[key] = k
	}
	k.last = now
	k.calls = append(k.calls, c)
	h.size += c.size()
	if len(k.calls) > keptCalls {
		h.size -= k.calls[0].size()
		k.calls = slices.Clone(k.calls[1:])
	}
}

// answered adds what the tool gave back to a call that is still kept.
func (h *history) answered(key, attempt, answer string, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.size+len(answer) > keptBytes {
		h.sweep(now)
	}
	k := h.calls[key]
	if k == nil {
		return
	}
	i := slices.IndexFunc(k.calls, func(c pastCall) bool { return c.attempt == attempt })
	if i < 0 {
		return
	}
	k.calls[i].Answer = answer
	h.size += len(answer)
}

// sweep drops what is old, or everything if nothing is.
func (h *history) sweep(now time.Time) {
	before := len(h.calls)
	for key, k := range h.calls {
		if now.Sub(k.last) > keptFor {
			for _, c := range k.calls {
				h.size -= c.size()
			}
			delete(h.calls, key)
		}
	}
	if len(h.calls) == before {
		clear(h.calls)
		h.size = 0
	}
}

func (h *history) of(key string, now time.Time) []pastCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := h.calls[key]
	if k == nil || now.Sub(k.last) > keptFor {
		return nil
	}
	return slices.Clone(k.calls)
}

// remembered is a decided call as the history keeps it. Arguments are kept
// only where the model may be shown them.
func (r *Review) remembered(c policy.Call, m message.Message, attempt, effect string) pastCall {
	past := pastCall{attempt: attempt, EarlierCall: EarlierCall{Server: c.Server, Op: c.Op, Object: c.Object, Effect: effect}}
	if r.Answers {
		past.Args = clip(argsText(m), shownArgs)
	}
	return past
}

// KeepsAnswer reports whether the model may later be shown the answer.
func (v Verdict) KeepsAnswer() bool { return v.Forward && v.tracked != nil && v.tracked.history != "" }

// Answered keeps the answer the agent was given, a JSON-RPC message, for
// questions about its next calls.
func (g *Gateway) Answered(v Verdict, msg []byte) {
	if v.KeepsAnswer() {
		g.earlier.answered(v.tracked.history, v.Attempt, clip(message.Text(msg), keptAnswer), g.now())
	}
}

// withoutAnswers gives the last calls without what they said and were told.
func withoutAnswers(past []pastCall) []EarlierCall {
	var out []EarlierCall
	for _, c := range past[max(0, len(past)-shownBare):] {
		out = append(out, EarlierCall{Server: c.Server, Op: c.Op, Object: c.Object, Effect: c.Effect})
	}
	return out
}

// withAnswers gives the calls with excerpts of their answers, the newest
// first in line for the room there is.
func withAnswers(past []pastCall, values []string) []EarlierCall {
	out := make([]EarlierCall, len(past))
	room := shownAllAnswers
	for i := len(past) - 1; i >= 0; i-- {
		out[i] = past[i].EarlierCall
		out[i].Answer = excerpt(past[i].Answer, values)
		if len(out[i].Answer) > room {
			out[i].Answer = ""
		}
		room -= len(out[i].Answer)
	}
	return out
}

const (
	wholeUpTo   = 800
	beginning   = 200
	around      = 300
	maxExcerpts = 12
	shortest    = 3
	cutMark     = " [cut] "
)

// excerpt gives a short answer whole, and of a long one its beginning and
// the places where the values stand.
func excerpt(text string, values []string) string {
	if len(text) <= wholeUpTo {
		return text
	}
	type span struct{ from, to int }
	spans := []span{{0, beginning}}
	for _, v := range values {
		for at := 0; len(spans) < maxExcerpts; {
			i := strings.Index(text[at:], v)
			if i < 0 {
				break
			}
			from, to := at+i-around, at+i+len(v)+around
			spans = append(spans, span{max(0, from), min(len(text), to)})
			at = min(len(text), to)
		}
	}
	slices.SortFunc(spans, func(a, b span) int { return a.from - b.from })
	var out strings.Builder
	end, room := 0, shownAnswer
	for _, s := range spans {
		from := max(s.from, end)
		to := min(s.to, from+room)
		if from >= to {
			continue
		}
		if from > end {
			out.WriteString(cutMark)
		}
		out.WriteString(text[from:to])
		end, room = to, room-(to-from)
	}
	if end < len(text) {
		out.WriteString(cutMark)
	}
	return strings.ToValidUTF8(out.String(), "")
}

// valuesIn lists the texts and numbers of a call's arguments that are long
// enough to be found again.
func valuesIn(v *canonical.Value) []string {
	var out []string
	var walk func(*canonical.Value)
	walk = func(v *canonical.Value) {
		text := ""
		switch {
		case v == nil:
			return
		case v.IsObject():
			for _, m := range v.Members() {
				walk(m.Value)
			}
		case v.Kind() == canonical.Array:
			for _, i := range v.Items() {
				walk(i)
			}
		case v.IsString():
			text = v.Str()
		case v.Kind() == canonical.Number:
			text = v.Text()
		}
		if len(text) >= shortest && !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	walk(v)
	return out
}
