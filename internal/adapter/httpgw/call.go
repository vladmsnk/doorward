package httpgw

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// agentDeadline is how long a stopped call waits for an agent that does
// not read (F-17).
const agentDeadline = 2 * time.Second

// call is one forwarded request. The gateway stops it from a goroutine of
// its own, so everything both touch is under mu, and mu is never held
// while anything is read or written.
type call struct {
	agent  *http.ResponseController
	cancel context.CancelFunc
	told   chan gateway.Stopped
	// tell sends the cancel message; nil when none is due.
	tell func(context.Context) string

	mu       sync.Mutex
	sent     bool
	cut      bool
	ended    bool
	passed   int64
	length   int64
	events   *events
	complete bool
}

func newCall(w http.ResponseWriter, cancel context.CancelFunc) *call {
	return &call{agent: http.NewResponseController(w), cancel: cancel, told: make(chan gateway.Stopped, 1), length: -1}
}

// Close cuts both ways: the tool server's connection now, the agent's if
// it does not take what is on its way.
func (c *call) Close() (gateway.Progress, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return gateway.Progress{}, false
	}
	c.cut = true
	c.cancel()
	_ = c.agent.SetWriteDeadline(time.Now().Add(agentDeadline))
	return c.progress(), true
}

func (c *call) Progress() (gateway.Progress, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.progress()
	p.Connection = record.ConnLeftOpen
	return p, !c.ended
}

func (c *call) progress() gateway.Progress {
	p := gateway.Progress{Connection: record.ConnClosed, Answer: record.AnswerNone}
	if !c.sent {
		p.Connection = record.ConnNeverOpened
	}
	if c.events != nil {
		p.Messages = c.events.messages
	}
	switch {
	case c.complete:
		p.Answer = record.AnswerComplete
	case c.passed > 0:
		p.Answer = record.AnswerPartial
	}
	return p
}

func (c *call) Cancel(ctx context.Context) string {
	c.mu.Lock()
	sent := c.sent
	c.mu.Unlock()
	if !sent || c.tell == nil {
		return record.CancelNotNeeded
	}
	return c.tell(ctx)
}

func (c *call) Stopped(s gateway.Stopped) { c.told <- s }

// send reports whether the request may go to the tool server.
func (c *call) send() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = !c.cut
	return c.sent
}

// begin notes how the answer comes.
func (c *call) begin(resp *http.Response, id []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.length = resp.ContentLength
	if isEventStream(resp.Header) && resp.ContentLength < 0 {
		c.events = &events{id: id}
	}
}

// isEventStream is false for a compressed stream: doorward can neither
// read it nor add to it.
func isEventStream(h http.Header) bool {
	enc := h.Get("Content-Encoding")
	return strings.HasPrefix(h.Get("Content-Type"), "text/event-stream") && (enc == "" || enc == "identity")
}

// pass counts a chunk as given to the agent and reports whether it may
// be written. It counts first, so a stop never claims less than the agent
// has.
func (c *call) pass(chunk []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cut {
		return false
	}
	c.passed += int64(len(chunk))
	if c.events != nil {
		c.events.read(chunk)
		c.complete = c.events.answered
	} else {
		c.complete = c.passed == c.length
	}
	return true
}

// finish ends the call and reports whether it ended by itself.
func (c *call) finish() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended = !c.cut
	return c.ended
}

// relay copies the answer as it arrives, flushing each chunk, and keeps a
// bounded copy when asked. It reports whether the whole answer was passed
// on.
func (c *call) relay(w http.ResponseWriter, resp *http.Response, seen io.Writer) bool {
	begun := false
	begin := func() {
		if !begun {
			begun = true
			copyHeaders(w.Header(), resp.Header)
			w.WriteHeader(resp.StatusCode)
		}
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if !c.pass(buf[:n]) {
				return false
			}
			begin()
			_, _ = seen.Write(buf[:n])
			if _, werr := w.Write(buf[:n]); werr != nil {
				return false
			}
			_ = c.agent.Flush()
		}
		if err != nil {
			if c.finish() {
				begin()
			}
			return errors.Is(err, io.EOF)
		}
	}
}

// answer tells the agent that its request was stopped, in the form the
// answer has so far (spec/withdrawal.md).
func (c *call) answer(w http.ResponseWriter, m message.Message, s gateway.Stopped) {
	_ = c.agent.SetWriteDeadline(time.Now().Add(agentDeadline))
	switch {
	case c.passed == 0:
		status, body := message.Stopped(m, s.Why, s.Attempt, s.Seq)
		if body != nil {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	case c.events != nil:
		_, _ = w.Write(c.events.end())
		if last := message.StoppedInStream(m, s.Why, s.Attempt, s.Seq); last != nil && !c.complete {
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", last)
		}
		_ = c.agent.Flush()
	case !c.complete:
		// The only sign HTTP has that an answer is not whole.
		panic(http.ErrAbortHandler)
	}
}
