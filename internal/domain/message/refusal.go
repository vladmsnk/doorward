package message

import (
	"encoding/json"
	"fmt"
)

// DeniedCode is the JSON-RPC error code of a refused request that is not
// a tool call.
const DeniedCode = -32001

// Refusal returns the HTTP status and body that answer a refused message
// (spec/gateway.md). seq is the decision record, 0 when it is written
// after the answer: attempt then finds it.
func Refusal(m Message, reason, attempt string, seq int64) (int, []byte) {
	if !m.Readable {
		return 400, []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"doorward: unreadable (` + m.Unreadable + `)"}}`)
	}
	if m.Kind != Request {
		return 403, nil
	}
	return 200, answer(m, "doorward: denied ("+reason+"), "+recordText(attempt, seq))
}

func recordText(attempt string, seq int64) string {
	if seq == 0 {
		return "record pending, attempt " + attempt
	}
	return fmt.Sprintf("record %d", seq)
}

func answer(m Message, text string) []byte {
	var body any
	if m.Method == "tools/call" {
		body = map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(m.SentID), "result": map[string]any{
			"content": []any{map[string]any{"type": "text", "text": text}}, "isError": true}}
	} else {
		body = map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(m.SentID), "error": map[string]any{"code": DeniedCode, "message": text}}
	}
	out, _ := json.Marshal(body)
	return out
}

func stoppedText(why, attempt string, seq int64) string {
	return "doorward: stopped (" + why + "), " + recordText(attempt, seq)
}

// Stopped returns the HTTP status and body for a request that was stopped
// before its answer began (spec/withdrawal.md). seq is the stop record, 0
// while it cannot be written.
func Stopped(m Message, why, attempt string, seq int64) (int, []byte) {
	if m.Kind != Request || m.ID == nil {
		return 403, nil
	}
	return 200, answer(m, stoppedText(why, attempt, seq))
}

// StoppedInStream returns the last message of an event stream that was
// stopped, nil when the stream answers no request.
func StoppedInStream(m Message, why, attempt string, seq int64) []byte {
	if m.Kind != Request || m.ID == nil {
		return nil
	}
	text := stoppedText(why, attempt, seq)
	if m.Op != OpListen {
		return answer(m, text)
	}
	return cancelled(m, text)
}

// Cancelled is the message that asks a tool server to stop a request. The
// reason names no person, patch or record.
func Cancelled(m Message) []byte { return cancelled(m, "access withdrawn") }

func cancelled(m Message, reason string) []byte {
	out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled",
		"params": map[string]any{"requestId": json.RawMessage(m.SentID), "reason": reason}})
	return out
}
