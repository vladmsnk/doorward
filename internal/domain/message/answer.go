package message

import (
	"bytes"
	"strings"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

// Answer finds the JSON-RPC response to the request with id in an answer
// body, plain JSON or a server-sent event stream. It returns the response
// and whether it reports an error (a JSON-RPC error or a tool result with
// isError). Requests of the tool server's own number independently and may
// have the same id.
func Answer(body []byte, eventStream bool, id []byte) (msg []byte, isError, found bool) {
	candidates := [][]byte{body}
	if eventStream {
		candidates = events(body)
	}
	for _, c := range candidates {
		v, err := canonical.Parse(c)
		if err != nil || !v.IsObject() || v.Get("id") == nil || v.Get("method") != nil || (v.Get("result") == nil && v.Get("error") == nil) {
			continue
		}
		got, err := canonical.EncodeLossy(v.Get("id"))
		if err != nil || !bytes.Equal(got, id) {
			continue
		}
		res := v.Get("result")
		isErr := v.Get("error") != nil || isTrue(res.Get("isError"))
		return c, isErr, true
	}
	return nil, false, false
}

// Text gives what a tool result says: its text blocks, or its structured
// content when it has none. It is empty for any other message.
func Text(msg []byte) string {
	v, err := canonical.Parse(msg)
	if err != nil || !v.IsObject() {
		return ""
	}
	result := v.Get("result")
	if result == nil || !result.IsObject() {
		return ""
	}
	var texts []string
	if blocks := result.Get("content"); blocks != nil && blocks.Kind() == canonical.Array {
		for _, b := range blocks.Items() {
			if text := b.Get("text"); text != nil && text.IsString() {
				texts = append(texts, text.Str())
			}
		}
	}
	if s := result.Get("structuredContent"); s != nil && len(texts) == 0 {
		b, _ := canonical.EncodeLossy(s)
		return string(b)
	}
	return strings.Join(texts, "\n")
}

func isTrue(v *canonical.Value) bool { return v != nil && v.Kind() == canonical.Bool && v.Bool() }

// events returns the data of each event of a text/event-stream body.
func events(body []byte) [][]byte {
	var out [][]byte
	var data []string
	flush := func() {
		if len(data) > 0 {
			out = append(out, []byte(strings.Join(data, "\n")))
			data = nil
		}
	}
	text := strings.TrimPrefix(string(body), "\ufeff")
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	for _, line := range strings.Split(text, "\n") {
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	flush()
	return out
}
