package message

import "testing"

// A stream may end its lines with CR, LF or both, and may begin with a
// byte order mark (HTML, server-sent events).
func TestAnswerIsFoundHoweverTheStreamEndsItsLines(t *testing.T) {
	const msg = `{"jsonrpc":"2.0","id":1,"result":{"isError":true}}`
	for name, stream := range map[string]string{
		"LF":   "event: message\ndata: " + msg + "\n\n",
		"CRLF": "event: message\r\ndata: " + msg + "\r\n\r\n",
		"CR":   "event: message\rdata: " + msg + "\r\r",
		"BOM":  "\ufeffdata: " + msg + "\n\n",
	} {
		if got, isError, found := Answer([]byte(stream), true, []byte("1")); !found || !isError || string(got) != msg {
			t.Errorf("%s: found %v, error %v, %q", name, found, isError, got)
		}
		if got := EventData([]byte(stream)); string(got) != msg {
			t.Errorf("%s: data %q", name, got)
		}
	}
}
