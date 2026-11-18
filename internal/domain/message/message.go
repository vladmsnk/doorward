// Package message reads the copy of an MCP request that doorward records
// on. The body itself is forwarded untouched (I-8). The rules are in
// spec/message.md.
package message

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type Kind int

const (
	// Unreadable: doorward cannot say what the body asks for.
	Unreadable Kind = iota
	// Request: a JSON-RPC call that expects an answer.
	Request
	// Notification: a call without an id. It expects no answer, and is
	// read like a request: a server may run it all the same.
	Notification
	// Response: the client's answer to a request of the server.
	Response
)

// MaxNameBytes bounds a method or tool name, so that a record never holds
// a cut-off name.
const MaxNameBytes = 256

const (
	methodToolsCall  = "tools/call"
	methodInitialize = "initialize"
)

type Message struct {
	Kind   Kind
	Reason record.ParseReason // set when Kind is Unreadable
	Method string
	Tool   string // the tool of a tools/call, when it names one
	// Arguments is the exact text of a tools/call's arguments, as sent.
	// It is nil when there are none.
	Arguments []byte
	// ClientName is how the client names itself in an initialize request.
	ClientName string
}

func Read(body []byte) Message {
	if err := canonical.Check(body); err != nil {
		return unreadable(reasonOf(err))
	}
	// Check has refused duplicate member names, so decoding into maps
	// reads each member unambiguously. Maps match names exactly.
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		if bytes.HasPrefix(bytes.TrimLeft(body, " \t\r\n"), []byte("[")) {
			return unreadable(record.ReasonBatch)
		}
		return unreadable(record.ReasonNotJSONRPC)
	}
	if otherCase(envelope, "jsonrpc", "method", "id", "params", "result", "error") {
		return unreadable(record.ReasonNotJSONRPC)
	}
	if version, ok := text(envelope["jsonrpc"]); !ok || version != "2.0" {
		return unreadable(record.ReasonNotJSONRPC)
	}
	rawMethod, hasMethod := envelope["method"]
	if !hasMethod {
		_, hasResult := envelope["result"]
		_, hasError := envelope["error"]
		if hasResult || hasError {
			return Message{Kind: Response}
		}
		return unreadable(record.ReasonNotJSONRPC)
	}
	method, ok := text(rawMethod)
	if !ok {
		return unreadable(record.ReasonNotJSONRPC)
	}
	if len(method) > MaxNameBytes {
		return unreadable(record.ReasonTooLarge)
	}
	msg := Message{Kind: Request, Method: method}
	if _, hasID := envelope["id"]; !hasID {
		msg.Kind = Notification
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(envelope["params"], &params) != nil {
		return msg
	}
	if method == methodInitialize {
		var client map[string]json.RawMessage
		if json.Unmarshal(params["clientInfo"], &client) == nil {
			msg.ClientName, _ = text(client["name"])
		}
		return msg
	}
	if method != methodToolsCall {
		return msg
	}
	if otherCase(params, "name", "arguments") {
		return unreadable(record.ReasonNotJSONRPC)
	}
	tool, ok := text(params["name"])
	if !ok || tool == "" {
		return msg
	}
	if len(tool) > MaxNameBytes {
		return unreadable(record.ReasonTooLarge)
	}
	msg.Tool, msg.Arguments = tool, params["arguments"]
	return msg
}

// otherCase reports whether object has a member that is one of names in
// another case. A reader that ignores case, as Go's encoding/json does for
// a struct, would take "Method" for "method" and read a different message
// than doorward records (T-5).
func otherCase(object map[string]json.RawMessage, names ...string) bool {
	for member := range object {
		for _, name := range names {
			if member != name && strings.EqualFold(member, name) {
				return true
			}
		}
	}
	return false
}

func unreadable(reason record.ParseReason) Message {
	return Message{Kind: Unreadable, Reason: reason}
}

func reasonOf(err error) record.ParseReason {
	switch {
	case errors.Is(err, canonical.ErrInvalidUTF8):
		return record.ReasonInvalidUTF8
	case errors.Is(err, canonical.ErrDuplicateKey):
		return record.ReasonDuplicateKey
	case errors.Is(err, canonical.ErrTooDeep):
		return record.ReasonTooLarge
	default:
		return record.ReasonInvalidJSON
	}
}

// text decodes raw as a JSON string. It reports false for anything else,
// null included.
func text(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}
