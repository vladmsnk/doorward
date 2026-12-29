package httpgw

import (
	"bytes"
	"fmt"
	"net/http"

	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// edit gives what of an answer may go on to the agent when chunk has
// arrived; end says nothing follows. done ends the answer there.
type edit func(chunk []byte, end bool) (out []byte, done bool)

func asItIs(chunk []byte, _ bool) ([]byte, bool) { return chunk, false }

// hold keeps an answer back until its things were looked at
// (spec/answers.md). Of an event stream only results wait: the server may
// need an answer to a request of its own before it gives one.
type hold struct {
	v      gateway.Verdict
	check  func(gateway.Verdict, []byte) *record.Answer
	header http.Header
	stream bool
	kept   []byte
	found  *record.Answer
}

func (h *Handler) hold(v gateway.Verdict, resp *http.Response) *hold {
	out := &hold{v: v, check: h.gw.CheckAnswer, header: resp.Header, stream: isEventStream(resp.Header)}
	resp.Header.Del("Content-Length")
	return out
}

func (h *hold) edit(chunk []byte, end bool) (out []byte, done bool) {
	h.kept = append(h.kept, chunk...)
	if h.stream {
		return h.events(end)
	}
	switch {
	case len(h.kept) > message.MaxBody:
		return h.withhold(gateway.Unread(h.v, catalog.AnswerTooLarge)), true
	case !end || len(h.kept) == 0:
		return nil, false
	case h.allowed(h.kept):
		return h.kept, false
	}
	return h.withhold(h.found), false
}

func (h *hold) events(end bool) (out []byte, done bool) {
	for {
		raw, rest := message.Event(h.kept, end)
		if raw == nil {
			break
		}
		h.kept = rest
		if data := message.EventData(raw); data == nil || h.allowed(data) {
			out = append(out, raw...)
		} else {
			out = append(out, h.withhold(h.found)...)
		}
	}
	if len(h.kept) > message.MaxBody {
		return append(out, h.withhold(gateway.Unread(h.v, catalog.AnswerTooLarge))...), true
	}
	return out, false
}

// allowed keeps the finding, that of a withheld answer before any other.
func (h *hold) allowed(msg []byte) bool {
	f := h.check(h.v, msg)
	if f == nil {
		return true
	}
	if h.found == nil || h.found.Effect == record.AnswerPassed {
		h.found = f
	}
	return f.Effect == record.AnswerPassed
}

func (h *hold) withhold(f *record.Answer) []byte {
	h.found = f
	body := message.Withheld(h.v.Message, f.Reason, h.v.Attempt)
	if h.stream {
		return messageEvent(body)
	}
	h.header.Del("Content-Encoding")
	h.header.Set("Content-Type", "application/json")
	return body
}

// messageEvent is one MCP message as an event of a stream.
func messageEvent(msg []byte) []byte {
	return fmt.Appendf(nil, "event: message\ndata: %s\n\n", msg)
}

// looked is the finding for an answer that was passed on as it came.
func (h *Handler) looked(v gateway.Verdict, seen *bounded, stream bool) *record.Answer {
	if seen.cut {
		return gateway.Unread(v, catalog.AnswerTooLarge)
	}
	if !stream {
		return h.gw.CheckAnswer(v, bytes.TrimSpace(seen.Bytes()))
	}
	watch := &hold{v: v, check: h.gw.CheckAnswer, stream: true}
	watch.edit(seen.Bytes(), true)
	return watch.found
}
