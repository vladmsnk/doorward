package message

import (
	"bytes"
	"testing"
)

func TestAnswer(t *testing.T) {
	plain := []byte(`{"jsonrpc":"2.0","id":7,"result":{"content":[],"isError":true}}`)
	if _, isErr, ok := Answer(plain, false, []byte("7")); !ok || !isErr {
		t.Fatal("plain error result")
	}
	sse := []byte("event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\nid: 1\ndata: {\"jsonrpc\":\"2.0\",\n" +
		"data: \"id\":\"a\",\"result\":{\"tools\":[]}}\n\n")
	msg, isErr, ok := Answer(sse, true, []byte(`"a"`))
	if !ok || isErr || string(msg) != "{\"jsonrpc\":\"2.0\",\n\"id\":\"a\",\"result\":{\"tools\":[]}}" {
		t.Fatalf("%q %v %v", msg, isErr, ok)
	}
	if _, _, ok := Answer(sse, true, []byte(`"b"`)); ok {
		t.Fatal("matched another id")
	}
	if _, isErr, ok := Answer([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}`), false, []byte("1")); !ok || !isErr {
		t.Fatal("JSON-RPC error")
	}
}

func TestRequestIDIsNamedAsItWasSent(t *testing.T) {
	for _, id := range []string{`7`, `"7"`, `12345678901234567890`, `1.0`, `-0`, `"a\u0062"`} {
		m := Read("POST", []byte(`{"jsonrpc":"2.0","id":`+id+`,"method":"prompts/get","params":{"name":"p"}}`), false, Headers{})
		if id == `"a\u0062"` {
			id = `"ab"`
		}
		want := []byte(`"id":` + id + `,`)
		if _, body := Refusal(m, "x", "a", 1); !bytes.Contains(body, want) {
			t.Errorf("refusal: want %s in %s", want, body)
		}
		if _, body := Stopped(m, "x", "aa", 1); !bytes.Contains(body, want) {
			t.Errorf("stopped: want %s in %s", want, body)
		}
	}
}

func TestStoppedForms(t *testing.T) {
	read := func(method, body string) Message { return Read(method, []byte(body), false, Headers{}) }
	listen := read("POST", `{"jsonrpc":"2.0","id":"l1","method":"subscriptions/listen","params":{}}`)
	cases := []struct {
		name   string
		m      Message
		status int
		stream string
	}{
		{"GET stream", read("GET", ""), 403, ""},
		{"notification", read("POST", `{"jsonrpc":"2.0","method":"notifications/x"}`), 403, ""},
		{"response", read("POST", `{"jsonrpc":"2.0","id":1,"result":{}}`), 403, ""},
		{"unreadable", read("POST", `{`), 403, ""},
		{"listen", listen, 200, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"reason":"doorward: stopped (revoked), record 9","requestId":"l1"}}`},
	}
	for _, x := range cases {
		if status, _ := Stopped(x.m, "revoked", "aa", 9); status != x.status {
			t.Errorf("%s: status %d", x.name, status)
		}
		if got := StoppedInStream(x.m, "revoked", "aa", 9); string(got) != x.stream {
			t.Errorf("%s: %s", x.name, got)
		}
	}
}

func TestText(t *testing.T) {
	for msg, want := range map[string]string{
		`{"result":{"content":[{"type":"text","text":"a"},{"type":"image","data":"x"},{"type":"text","text":"b"}]}}`: "a\nb",
		`{"result":{"structuredContent":{"b":1,"a":"x"}}}`:                                                           `{"a":"x","b":1}`,
		`{"result":{"content":[{"type":"text","text":"a"}],"structuredContent":{"b":1}}}`:                            "a",
		`{"result":{"content":"text"}}`:                                                                              "",
		`{"result":[]}`:                                                                                              "",
		`{"error":{"message":"no"}}`:                                                                                 "",
		`not json`:                                                                                                   "",
	} {
		if got := Text([]byte(msg)); got != want {
			t.Errorf("%s: %q, want %q", msg, got, want)
		}
	}
}
