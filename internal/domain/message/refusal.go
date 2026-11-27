package message

import (
	"encoding/json"
	"fmt"
)

// DeniedCode is the JSON-RPC error code of a refused request that is not
// a tool call.
const DeniedCode = -32001

// Refusal returns the HTTP status and body that answer a refused message
// (spec/gateway.md). seq is the decision record, 0 when none was written.
func Refusal(m Message, reason string, seq int64) (int, []byte) {
	if !m.Readable {
		return 400, []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"doorward: unreadable (` + m.Unreadable + `)"}}`)
	}
	if m.Kind != Request {
		return 403, nil
	}
	text := "doorward: denied (" + reason + ")"
	if seq > 0 {
		text += fmt.Sprintf(", record %d", seq)
	}
	var body any
	if m.Method == "tools/call" {
		body = map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(m.ID), "result": map[string]any{
			"content": []any{map[string]any{"type": "text", "text": text}}, "isError": true}}
	} else {
		body = map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(m.ID), "error": map[string]any{"code": DeniedCode, "message": text}}
	}
	out, _ := json.Marshal(body)
	return 200, out
}
