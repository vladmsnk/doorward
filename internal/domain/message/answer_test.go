package message

import "testing"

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
