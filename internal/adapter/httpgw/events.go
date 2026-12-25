package httpgw

import (
	"bytes"

	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/domain/message"
)

// events follows a server-sent event stream while it is passed on: how
// many whole messages the agent has, whether the answer to its request is
// one of them, and whether an event is under way.
type events struct {
	id       []byte
	messages int64
	answered bool
	// huge: the last message was too long to read.
	huge bool
	// given takes the event ids, unless nil. each gets every message.
	given *gateway.EventIDs
	each  func(data []byte)

	line, data []byte
	name       string
	tooLong    bool
	begun      bool // something of an event was read
	afterCR    bool
}

func (e *events) read(chunk []byte) {
	for len(chunk) > 0 {
		if e.afterCR && chunk[0] == '\n' {
			e.afterCR = false
			chunk = chunk[1:]
			continue
		}
		e.afterCR = false
		i := bytes.IndexAny(chunk, "\r\n")
		if i < 0 {
			e.add(chunk)
			return
		}
		e.add(chunk[:i])
		e.afterCR = chunk[i] == '\r'
		e.endLine()
		chunk = chunk[i+1:]
	}
}

func (e *events) add(b []byte) {
	if len(b) == 0 {
		return
	}
	e.begun = true
	if len(e.line)+len(e.data)+len(b) > maxInspect {
		e.tooLong = true
		b = b[:min(len(b), 1)]
	}
	e.line = append(e.line, b...)
}

func (e *events) endLine() {
	line := e.line
	e.line = e.line[:0]
	if len(line) > 0 {
		field, value, _ := bytes.Cut(line, []byte(":"))
		value = bytes.TrimPrefix(value, []byte(" "))
		switch string(field) {
		case "data":
			e.data = append(append(e.data, value...), '\n')
		case "event":
			e.name = string(value)
		case "id":
			e.give(value)
		}
		return
	}
	data := bytes.TrimSuffix(e.data, []byte("\n"))
	if len(data) > 0 && (e.name == "" || e.name == "message") {
		e.messages++
		e.huge = e.tooLong
		if e.id != nil && !e.answered && !e.tooLong {
			_, _, e.answered = message.Answer(data, false, e.id)
		}
		if e.each != nil && !e.tooLong {
			e.each(data)
		}
	}
	e.data, e.name, e.tooLong, e.begun = e.data[:0], "", false, false
}

func (e *events) give(id []byte) {
	if e.given != nil && len(id) > 0 {
		e.given.Add(string(id))
	}
}

// endsHuge: a message too long to read that ends a stream is taken for the
// answer.
func (e *events) endsHuge() bool { return e != nil && e.huge }

// cut notes an event id whose line is under way: the agent may have it.
func (e *events) cut() {
	if id, ok := bytes.CutPrefix(e.line, []byte("id:")); ok {
		e.give(bytes.TrimPrefix(id, []byte(" ")))
	}
}

// end is what to write so that a new event can follow. An event cut in
// the middle gets a name no MCP client listens to, so that its half is
// not read as a message.
func (e *events) end() []byte {
	switch {
	case !e.begun:
		return nil
	case len(e.line) > 0:
		return []byte("\nevent: cut\n\n")
	default:
		return []byte("event: cut\n\n")
	}
}
