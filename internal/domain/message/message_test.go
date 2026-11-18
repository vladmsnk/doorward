package message

import (
	"strings"
	"testing"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

func TestReadUnreadable(t *testing.T) {
	long := strings.Repeat("m", MaxNameBytes+1)
	tests := []struct {
		name, body string
		want       record.ParseReason
	}{
		{"empty", ``, record.ReasonInvalidJSON},
		{"not JSON", `{"jsonrpc":"2.0",`, record.ReasonInvalidJSON},
		{"text after the message", `{"jsonrpc":"2.0","id":1,"method":"ping"} x`, record.ReasonInvalidJSON},
		{"invalid UTF-8", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"p\xff\"}", record.ReasonInvalidUTF8},
		{"lone surrogate", `{"jsonrpc":"2.0","id":1,"method":"\ud800"}`, record.ReasonInvalidUTF8},
		{"two methods", `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}`, record.ReasonDuplicateKey},
		{"two methods, one escaped", `{"jsonrpc":"2.0","id":1,"method":"tools/list","\u006dethod":"tools/call"}`, record.ReasonDuplicateKey},
		{"two tool names", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get","name":"pay"}}`, record.ReasonDuplicateKey},
		{"duplicate inside the arguments", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"iban":"A","iban":"B"}}}`, record.ReasonDuplicateKey},
		{"a batch", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, record.ReasonBatch},
		{"a batch after spaces", " \n[]", record.ReasonBatch},
		{"a string", `"tools/call"`, record.ReasonNotJSONRPC},
		{"null", `null`, record.ReasonNotJSONRPC},
		{"no version", `{"id":1,"method":"ping"}`, record.ReasonNotJSONRPC},
		{"version 1.0", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, record.ReasonNotJSONRPC},
		{"version as a number", `{"jsonrpc":2.0,"id":1,"method":"ping"}`, record.ReasonNotJSONRPC},
		{"method as a number", `{"jsonrpc":"2.0","id":1,"method":7}`, record.ReasonNotJSONRPC},
		{"method null", `{"jsonrpc":"2.0","id":1,"method":null}`, record.ReasonNotJSONRPC},
		{"method in another case", `{"jsonrpc":"2.0","id":1,"Method":"tools/call"}`, record.ReasonNotJSONRPC},
		{"a second method in another case", `{"jsonrpc":"2.0","id":1,"method":"ping","Method":"tools/call"}`, record.ReasonNotJSONRPC},
		{"id in another case", `{"jsonrpc":"2.0","ID":1,"method":"tools/call","params":{"name":"pay"}}`, record.ReasonNotJSONRPC},
		{"params in another case", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get"},"Params":{"name":"pay"}}`, record.ReasonNotJSONRPC},
		{"params spelled with a long s", `{"jsonrpc":"2.0","id":1,"method":"tools/call","param\u017f":{"name":"pay"}}`, record.ReasonNotJSONRPC},
		{"a result beside a method in another case", `{"jsonrpc":"2.0","result":{},"Method":"tools/call"}`, record.ReasonNotJSONRPC},
		{"tool name in another case", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"pay"}}`, record.ReasonNotJSONRPC},
		{"a second tool name in another case", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get","Name":"pay"}}`, record.ReasonNotJSONRPC},
		{"arguments in another case", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{},"Arguments":{"amount":1}}}`, record.ReasonNotJSONRPC},
		{"a notification with the tool name in another case", `{"jsonrpc":"2.0","method":"tools/call","params":{"Name":"pay"}}`, record.ReasonNotJSONRPC},
		{"a notification with a tool name too long", `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"` + long + `"}}`, record.ReasonTooLarge},
		{"neither method nor result", `{"jsonrpc":"2.0","id":1}`, record.ReasonNotJSONRPC},
		{"too deep", `{"jsonrpc":"2.0","id":1,"method":"m","params":` + strings.Repeat("[", canonical.MaxDepth) + strings.Repeat("]", canonical.MaxDepth) + `}`, record.ReasonTooLarge},
		{"method name too long", `{"jsonrpc":"2.0","id":1,"method":"` + long + `"}`, record.ReasonTooLarge},
		{"tool name too long", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + long + `"}}`, record.ReasonTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Read([]byte(tt.body))
			if got.Kind != Unreadable || got.Reason != tt.want {
				t.Errorf("kind %d, reason %q; want unreadable, %q", got.Kind, got.Reason, tt.want)
			}
			if got.Method != "" || got.Tool != "" || got.Arguments != nil {
				t.Errorf("an unreadable message says what it asks for: %+v", got)
			}
		})
	}
}

func TestRead(t *testing.T) {
	tests := []struct {
		name, body string
		want       Message
	}{
		{"tools/call", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pay","arguments":{"amount":1200}}}`,
			Message{Kind: Request, Method: "tools/call", Tool: "pay", Arguments: []byte(`{"amount":1200}`)}},
		{"arguments keep their exact text", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pay","arguments":{ "amount" : 1.20e3 }}}`,
			Message{Kind: Request, Method: "tools/call", Tool: "pay", Arguments: []byte(`{ "amount" : 1.20e3 }`)}},
		{"inexact number in the arguments", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pay","arguments":{"iban":12345678901234567891}}}`,
			Message{Kind: Request, Method: "tools/call", Tool: "pay", Arguments: []byte(`{"iban":12345678901234567891}`)}},
		{"inexact number as the id", `{"jsonrpc":"2.0","id":12345678901234567891,"method":"tools/list"}`,
			Message{Kind: Request, Method: "tools/list"}},
		{"tools/call without arguments", `{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"list"}}`,
			Message{Kind: Request, Method: "tools/call", Tool: "list"}},
		{"tools/call without a name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}`,
			Message{Kind: Request, Method: "tools/call"}},
		{"tools/call with a name that is not text", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":7}}`,
			Message{Kind: Request, Method: "tools/call"}},
		{"tools/call with params that are not an object", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["pay"]}`,
			Message{Kind: Request, Method: "tools/call"}},
		{"another method ignores params.name", `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"name":"pay","uri":"file:///x"}}`,
			Message{Kind: Request, Method: "resources/read"}},
		{"escaped method name", `{"jsonrpc":"2.0","id":1,"method":"tools\/c\u0061ll","params":{"name":"pay"}}`,
			Message{Kind: Request, Method: "tools/call", Tool: "pay"}},
		{"initialize names the client", `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"Claude Code","version":"2.1"}}}`,
			Message{Kind: Request, Method: "initialize", ClientName: "Claude Code"}},
		{"initialize without client info", `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}`, Message{Kind: Request, Method: "initialize"}},
		{"initialize with a client name that is not text", `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"clientInfo":{"name":["x"]}}}`, Message{Kind: Request, Method: "initialize"}},
		{"client info outside initialize is not read", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"clientInfo":{"name":"Claude Code"}}}`, Message{Kind: Request, Method: "tools/list"}},
		{"id null", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, Message{Kind: Request, Method: "ping"}},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, Message{Kind: Notification, Method: "notifications/initialized"}},
		{"tools/call sent as a notification", `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"pay","arguments":{"amount":1}}}`,
			Message{Kind: Notification, Method: "tools/call", Tool: "pay", Arguments: []byte(`{"amount":1}`)}},
		{"response with a result", `{"jsonrpc":"2.0","id":3,"result":{}}`, Message{Kind: Response}},
		{"response with an error", `{"jsonrpc":"2.0","id":3,"error":{"code":-1,"message":"no"}}`, Message{Kind: Response}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Read([]byte(tt.body))
			if got.Kind != tt.want.Kind || got.Reason != "" || got.Method != tt.want.Method || got.Tool != tt.want.Tool || string(got.Arguments) != string(tt.want.Arguments) || got.ClientName != tt.want.ClientName {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func FuzzRead(f *testing.F) {
	for _, seed := range []string{
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pay","arguments":{"amount":1200}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`[{"jsonrpc":"2.0"}]`, `{"jsonrpc":"2.0","id":1,"result":1}`, `{`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		msg := Read(body)
		switch msg.Kind {
		case Unreadable:
			if msg.Reason == "" || msg.Method != "" || msg.Tool != "" || msg.Arguments != nil {
				t.Fatalf("unreadable: %+v", msg)
			}
		case Request, Notification, Response:
			if msg.Reason != "" || len(msg.Method) > MaxNameBytes || len(msg.Tool) > MaxNameBytes {
				t.Fatalf("readable: %+v", msg)
			}
			if canonical.Check(body) != nil {
				t.Fatalf("read a body the encoder refuses: %q", body)
			}
			if msg.Tool != "" && (msg.Kind != Request || msg.Method != methodToolsCall) {
				t.Fatalf("a tool outside a tools/call request: %+v", msg)
			}
			if msg.Arguments != nil && canonical.Check(msg.Arguments) != nil {
				t.Fatalf("arguments that are not JSON: %q", msg.Arguments)
			}
		default:
			t.Fatalf("unknown kind %d", msg.Kind)
		}
	})
}
