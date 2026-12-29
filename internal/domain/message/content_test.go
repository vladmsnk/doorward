package message

import (
	"bytes"
	"testing"
)

func TestContentsThatCannotBeRead(t *testing.T) {
	for _, s := range []string{
		``, `[]`, `[{"jsonrpc":"2.0","id":1,"result":{}}]`, `{"jsonrpc":"2.0","id":1}`,
		`{"id":1,"result":{"content":[{"type":"text","text":"plain words"}]}}`,
		`{"id":1,"result":{"content":[{"type":"text","text":""}]}}`,
		`{"id":1,"result":{"content":[{"type":"text","text":"[]"},{"type":"image","data":"AA"}]}}`,
		`{"id":1,"result":{"content":[{"type":"text"}]}}`,
		`{"id":1,"result":{"content":"[]"}}`,
		`{"id":1,"result":{"content":[],"extra":{"secret":1}}}`,
		`{"id":1,"result":{"content":[],"Content":[]}}`,
		`{"id":1,"result":{"content":[]},"Result":{}}`,
		`{"id":1,"result":{"content":[]},"error":{}}`,
		`{"id":1,"method":"ping","result":{"content":[]}}`,
		`{"id":1,"result":[]}`,
	} {
		if c, free, ok := Contents([]byte(s)); ok || free || c != nil {
			t.Errorf("%s: %v %v %v", s, c, free, ok)
		}
	}
}

func TestContents(t *testing.T) {
	for s, want := range map[string]struct {
		n    int
		free bool
	}{
		`{"id":1,"result":{"content":[{"type":"text","text":"[]"}],"structuredContent":{"items":[]},"_meta":{}}}`: {2, false},
		`{"id":1,"result":{"content":[]}}`: {0, false},
		`{"id":1,"result":{"content":[{"type":"text","text":"no such issue"}],"isError":true}}`: {0, true},
		`{"id":1,"error":{"code":1,"message":"x"}}`:                                             {0, true},
		`{"method":"notifications/progress","params":{}}`:                                       {0, true},
		`{"id":9,"method":"elicitation/create","params":{}}`:                                    {0, true},
	} {
		if c, free, ok := Contents([]byte(s)); !ok || free != want.free || len(c) != want.n {
			t.Errorf("%s: %v %v %v", s, c, free, ok)
		}
	}
}

func TestEvents(t *testing.T) {
	for _, eol := range []string{"\n", "\r\n", "\r"} {
		one, two := "event: message"+eol+"data: {\"a\":"+eol+"data: 1}"+eol+eol, ": ping"+eol+eol
		stream := []byte(one + two + "data: last")
		raw, rest := Event(stream, false)
		if string(raw) != one || string(EventData(raw)) != "{\"a\":\n1}" {
			t.Fatalf("%q: %q", eol, raw)
		}
		if raw, rest = Event(rest, false); string(raw) != two || EventData(raw) != nil {
			t.Fatalf("%q: %q", eol, raw)
		}
		if raw, _ = Event(rest, false); raw != nil {
			t.Fatalf("%q: half an event: %q", eol, raw)
		}
		if raw, _ = Event(rest, true); string(EventData(raw)) != "last" {
			t.Fatalf("%q: the end: %q", eol, raw)
		}
	}
	if string(EventData([]byte("\ufeffdata: x\n\n"))) != "x" {
		t.Fatal("a mark at the start hides data")
	}
	if raw, _ := Event([]byte("data: x\r\n\r"), false); raw != nil {
		t.Fatal("ended although a line feed may follow")
	}
}

// FuzzEvent: cutting a stream anywhere loses and adds no byte.
func FuzzEvent(f *testing.F) {
	f.Add([]byte("data: 1\r\n\r\ndata: 2\n\n: x\r\r"), 5)
	f.Fuzz(func(t *testing.T, stream []byte, at int) {
		if at < 0 || at > len(stream) {
			return
		}
		var whole, cut [][]byte
		split := func(b []byte, end bool, to *[][]byte) []byte {
			for {
				raw, rest := Event(b, end)
				if raw == nil {
					return b
				}
				*to, b = append(*to, bytes.Clone(raw)), rest
			}
		}
		split(stream, true, &whole)
		rest := split(bytes.Clone(stream[:at]), false, &cut)
		split(append(bytes.Clone(rest), stream[at:]...), true, &cut)
		if !bytes.Equal(bytes.Join(whole, nil), stream) || !bytes.Equal(bytes.Join(whole, []byte("|")), bytes.Join(cut, []byte("|"))) {
			t.Fatalf("%q %q", whole, cut)
		}
	})
}
