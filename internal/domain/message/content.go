package message

import (
	"bytes"
	"slices"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

// Contents reads what one message of a tool server holds (spec/answers.md).
// free is true for a message that is no result: a request or notification
// of the server's own, or an error. ok is false when it cannot be read.
func Contents(msg []byte) (contents []*canonical.Value, free, ok bool) {
	v, err := canonical.Parse(msg)
	if err != nil || !v.IsObject() || variant(v, envelopeNames) {
		return nil, false, false
	}
	result, failed := v.Get("result"), v.Get("error") != nil
	switch {
	case result == nil:
		free = failed || v.Get("method") != nil
		return nil, free, free
	case failed || v.Get("method") != nil || !result.IsObject() || variant(result, resultNames):
		return nil, false, false
	case isTrue(result.Get("isError")):
		return nil, true, true
	}
	for _, m := range result.Members() {
		if !slices.Contains(resultNames, m.Name) {
			return nil, false, false
		}
	}
	if s := result.Get("structuredContent"); s != nil && s.Kind() != canonical.Null {
		contents = append(contents, s)
	}
	blocks := result.Get("content")
	if blocks == nil || blocks.Kind() == canonical.Null {
		return contents, false, true
	}
	if blocks.Kind() != canonical.Array {
		return nil, false, false
	}
	for _, b := range blocks.Items() {
		kind, text := b.Get("type"), b.Get("text")
		if kind == nil || !kind.IsString() || kind.Str() != "text" || text == nil || !text.IsString() {
			return nil, false, false
		}
		read, err := canonical.Parse([]byte(text.Str()))
		if err != nil {
			return nil, false, false
		}
		contents = append(contents, read)
	}
	return contents, false, true
}

var resultNames = []string{"content", "structuredContent", "isError", "_meta", "resultType"}

// Event cuts the first whole event off a server-sent event stream: its
// bytes, up to and with the empty line that ends it. end says that no more
// bytes follow, which ends the last event too. raw is nil when there is no
// whole one yet.
func Event(stream []byte, end bool) (raw, rest []byte) {
	start := 0
	for i := 0; i < len(stream); i++ {
		if stream[i] != '\n' && stream[i] != '\r' {
			continue
		}
		next := i + 1
		if stream[i] == '\r' {
			if next == len(stream) && !end {
				return nil, stream
			}
			if next < len(stream) && stream[next] == '\n' {
				next++
			}
		}
		if i == start {
			return stream[:next], stream[next:]
		}
		start, i = next, next-1
	}
	if end && len(stream) > 0 {
		return stream, nil
	}
	return nil, stream
}

// EventData is the data of one event, nil when it has none.
func EventData(raw []byte) []byte {
	raw = bytes.TrimPrefix(raw, []byte("\ufeff"))
	raw = bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), []byte("\r"), []byte("\n"))
	if all := events(append(raw, "\n\n"...)); len(all) > 0 {
		return all[0]
	}
	return nil
}

// Withheld answers a tool call that was carried out and whose answer the
// agent may not have.
func Withheld(m Message, reason, attempt string) []byte {
	return answer(m, "doorward: answer withheld ("+reason+"), the call was carried out, attempt "+attempt)
}
