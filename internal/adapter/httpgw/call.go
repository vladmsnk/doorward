package httpgw

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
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

// call is one forwarded request, until its answer ended: an answer can
// come in parts, fetched by other calls after its own connection ended.
// The gateway stops it from a goroutine of its own, so everything both
// touch is under mu. mu is never held while anything is read or written,
// nor together with another call's.
type call struct {
	// m holds only what names the request, as it may wait for long.
	m      message.Message
	agent  *http.ResponseController
	cancel context.CancelFunc
	told   chan notice
	// tell sends the cancel message; nil when MCP has none for it. closing
	// the connection says the same, if the version named is true.
	tell    func(context.Context) string
	closing bool
	session string
	// given takes the ids of the events the agent has of this answer.
	given *gateway.EventIDs
	// rest are the calls whose answer this one may carry on; sure when it
	// does.
	rest []*call
	sure bool
	// keeps is what it takes to wait, in bytes.
	keeps int64

	mu       sync.Mutex
	sent     bool
	cut      bool
	ended    bool
	to       *url.URL // where the tool server sent the request on to
	failed   bool     // refused by the tool server
	gaveUp   bool     // a proxy did not wait for the tool server
	broken   bool     // the connection, on either side
	passed   int64
	length   int64
	events   *events
	complete bool
	// waiting: its own connection ended without the answer. fetchers are
	// the calls that carry it on now, fetched and messages what they passed
	// on.
	waiting  bool
	fetchers map[*call]bool
	fetched  int64
	messages int64
	notice   *notice
}

// notice tells of the stop of a call to whoever answers the agent.
type notice struct {
	of      *call
	stopped gateway.Stopped
}

func newCall(w http.ResponseWriter, cancel context.CancelFunc, v gateway.Verdict) *call {
	m := message.Message{Kind: v.Message.Kind, Method: v.Message.Method, Op: v.Message.Op, ID: bytes.Clone(v.Message.ID), SentID: bytes.Clone(v.Message.SentID)}
	c := &call{m: m, agent: http.NewResponseController(w), cancel: cancel, length: -1, given: v.Events, fetchers: map[*call]bool{}}
	for _, of := range v.Rest {
		c.rest = append(c.rest, of.(*call))
	}
	c.sure = v.RestSure
	c.told = make(chan notice, 1+len(c.rest))
	return c
}

// Close cuts both ways: the tool server's connection now, the agent's if
// it does not take what is on its way.
func (c *call) Close() (gateway.Progress, bool) {
	c.mu.Lock()
	if c.ended {
		c.mu.Unlock()
		return gateway.Progress{}, false
	}
	c.cutLocked()
	p, fetchers := c.progress(), slices.Collect(maps.Keys(c.fetchers))
	c.mu.Unlock()
	for _, f := range fetchers {
		f.cutOff()
	}
	return p, true
}

func (c *call) cutLocked() {
	c.cut = true
	if c.events != nil {
		c.events.cut()
	}
	if !c.waiting {
		c.cancel()
		_ = c.agent.SetWriteDeadline(time.Now().Add(agentDeadline))
	}
}

// cutOff ends the connection of a call whose answer is, or may be, the
// rest of a stopped one.
func (c *call) cutOff() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.ended {
		c.cutLocked()
	}
}

func (c *call) Progress() (gateway.Progress, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.progress()
	p.Waiting = p.Connection == record.ConnNotOpen
	p.Connection = record.ConnLeftOpen
	return p, !c.ended
}

func (c *call) progress() gateway.Progress {
	p := gateway.Progress{Connection: record.ConnClosed, Answer: record.AnswerNone, Messages: c.messages}
	switch {
	case !c.sent:
		p.Connection = record.ConnNeverOpened
	case c.waiting && len(c.fetchers) == 0:
		p.Connection = record.ConnNotOpen
	}
	if c.events != nil {
		p.Messages += c.events.messages
	}
	switch {
	case c.complete:
		p.Answer = record.AnswerComplete
	case c.passed+c.fetched > 0:
		p.Answer = record.AnswerPartial
	}
	return p
}

func (c *call) Cancel(ctx context.Context) string {
	c.mu.Lock()
	sent := c.sent
	c.mu.Unlock()
	if !sent || c.tell == nil || c.closed() {
		return record.CancelNotNeeded
	}
	return c.tell(ctx)
}

func (c *call) Stopped(s gateway.Stopped) {
	c.mu.Lock()
	n := notice{c, s}
	c.notice = &n
	tell := slices.Collect(maps.Keys(c.fetchers))
	if !c.waiting {
		tell = append(tell, c)
	}
	c.mu.Unlock()
	for _, to := range tell {
		to.told <- n
	}
}

// attach has the calls whose answer this one may carry on end it with
// them. One that was stopped since the decision does so at once.
func (c *call) attach() {
	for _, of := range c.rest {
		of.mu.Lock()
		of.fetchers[c] = true
		cut, n := of.cut, of.notice
		of.mu.Unlock()
		if cut {
			c.cutOff()
		}
		if n != nil {
			c.told <- *n
		}
	}
}

// detach is attach undone. A call whose answer came this way has ended.
func (c *call) detach() {
	c.mu.Lock()
	huge := c.sure && !c.broken && c.events.endsHuge()
	c.mu.Unlock()
	for _, of := range c.rest {
		of.mu.Lock()
		delete(of.fetchers, c)
		if of.waiting && (of.complete || huge) && !of.cut {
			of.ended = true
		}
		of.mu.Unlock()
	}
}

// send reports whether the request may go to the tool server.
func (c *call) send() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = !c.cut
	return c.sent
}

// begin notes how the answer comes.
func (c *call) begin(resp *http.Response) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gaveUp = resp.StatusCode == http.StatusGatewayTimeout || resp.StatusCode == timeoutOccurred
	c.length, c.failed = resp.ContentLength, resp.StatusCode >= 400 && !c.gaveUp
	if !isEventStream(resp.Header) {
		return
	}
	c.events = &events{id: c.m.ID, given: c.given}
	switch {
	case len(c.rest) == 0:
	case c.sure:
		c.events.given = c.rest[0].given
	default:
		// Nobody can say whose they are.
		c.events.given = nil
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
	if c.cut {
		c.mu.Unlock()
		return false
	}
	c.passed += int64(len(chunk))
	var whole [][]byte
	if c.events != nil {
		if len(c.rest) > 0 {
			c.events.each = func(data []byte) { whole = append(whole, bytes.Clone(data)) }
		}
		c.events.read(chunk)
		c.complete = c.events.answered
	} else {
		c.complete = c.passed == c.length && !c.gaveUp
	}
	c.mu.Unlock()
	for _, of := range c.rest {
		if !of.carried(len(chunk), whole, c.sure) {
			c.cutOff()
			return false
		}
	}
	return true
}

// carried counts what another call passed on of this one's answer, and
// reports whether it may be. Unless surely, it may be another's: that
// neither counts nor ends this one.
func (c *call) carried(size int, whole [][]byte, surely bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cut {
		return false
	}
	if !surely {
		return true
	}
	c.fetched += int64(size)
	c.messages += int64(len(whole))
	for _, data := range whole {
		if c.m.ID != nil && !c.complete {
			_, _, c.complete = message.Answer(data, false, c.m.ID)
		}
	}
	return true
}

// finish ends the call's own connection and reports whether that ended by
// itself.
func (c *call) finish() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.waiting || c.ended:
	case c.cut:
		return false
	case c.goesOn():
		c.waiting = true
		// The connection serves the next request now.
		c.agent, c.cancel = nil, nil
		if c.events != nil {
			c.messages += c.events.messages
			c.events = nil
		}
	default:
		c.ended = true
	}
	return true
}

// goesOn reports whether the tool server may work on although the
// connection ended: there is no answer, the connection broke or the agent
// can ask for the rest, and the MCP version takes neither for a cancel.
func (c *call) goesOn() bool {
	return c.tell != nil && !c.closed() && c.sent && !c.failed && !c.complete && (c.broken || c.gaveUp || (c.given.Any() && !c.events.endsHuge()))
}

// closed reports whether a closed connection cancels the request. The
// agent names the version, but a tool server that gives event ids lets
// the rest be asked for, which that version has no means for.
func (c *call) closed() bool { return c.closing && !c.given.Any() }

func (c *call) breaks() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.broken = true
}

// timeoutOccurred is what one large proxy answers in place of 504.
const timeoutOccurred = 524

// held is what the call keeps in memory while it goes on without a
// connection, 0 when it does not.
func (c *call) held() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.waiting {
		return 0
	}
	return c.keeps
}

func (c *call) moved(to *url.URL) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.to = to
}

func (c *call) where() *url.URL {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.to
}

// whole notes that an answer that is no event stream was passed on to its
// end.
func (c *call) whole() {
	c.mu.Lock()
	defer c.mu.Unlock()
	// After a cut the record says it was not, and the agent must see that.
	c.complete = c.complete || (c.events == nil && !c.cut && !c.gaveUp)
}

// relay copies the answer as it arrives, as far as ed lets it, flushing
// each chunk, and keeps a bounded copy. It reports whether the whole answer was passed
// on.
func (c *call) relay(w http.ResponseWriter, resp *http.Response, seen io.Writer, ed edit) bool {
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
		out, done := ed(buf[:n], errors.Is(err, io.EOF))
		if done {
			err = io.EOF
		}
		if len(out) > 0 {
			if !c.pass(out) {
				return false
			}
			begin()
			_, _ = seen.Write(out)
			if _, werr := w.Write(out); werr != nil {
				c.breaks()
				return false
			}
			_ = c.agent.Flush()
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				c.whole()
			} else {
				c.breaks()
			}
			if c.finish() {
				begin()
			}
			return errors.Is(err, io.EOF)
		}
	}
}

// why waits for the notice to answer the agent with. That of the call
// whose answer this is says more than that of the stream that carries it.
func (c *call) why() notice {
	n := <-c.told
	for n.of == c && c.restCut() {
		n = <-c.told
	}
	return n
}

func (c *call) restCut() bool {
	return slices.ContainsFunc(c.rest, func(of *call) bool {
		of.mu.Lock()
		defer of.mu.Unlock()
		return of.cut
	})
}

// answer tells the agent that its request was stopped, in the form the
// answer has so far (spec/withdrawal.md).
func (c *call) answer(w http.ResponseWriter, n notice) {
	_ = c.agent.SetWriteDeadline(time.Now().Add(agentDeadline))
	n.of.mu.Lock()
	// Unless surely, it is told only in place of a connection, and not in
	// another session, where the id may name another request.
	untold := !n.of.complete && (n.of == c || c.sure || (n.of.waiting && (c.session == "" || c.session == n.of.session)))
	n.of.mu.Unlock()
	s := n.stopped
	last := message.StoppedInStream(n.of.m, s.Why, s.Attempt, s.Seq)
	switch {
	case c.passed == 0 && n.of != c && last != nil && untold:
		// A GET has no other place for the answer to another request.
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", last)
	case c.passed == 0:
		status, body := message.Stopped(c.m, s.Why, s.Attempt, s.Seq)
		if body != nil {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	case c.events != nil && c.length < 0:
		_, _ = w.Write(c.events.end())
		if last != nil && untold {
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", last)
		}
		_ = c.agent.Flush()
	case untold:
		// The only sign HTTP has that an answer is not whole.
		panic(http.ErrAbortHandler)
	}
}
