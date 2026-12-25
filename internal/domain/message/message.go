// Package message reads what doorward needs from one MCP request
// (spec/message.md). It reads a copy; the bytes forwarded are the bytes
// received.
package message

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// MaxBody is the largest body read; longer bodies are unreadable.
const MaxBody = 4 << 20

const (
	OpResponse   = "rpc:response"
	OpStream     = "rpc:stream"
	OpSessionEnd = "rpc:session_end"
	OpListen     = "rpc:subscriptions/listen"
)

type Kind int

const (
	Request Kind = iota
	Notification
	Response
	Stream
	SessionEnd
)

type Message struct {
	Kind       Kind
	Readable   bool
	Unreadable string
	Method     string
	Op         string
	Protocol   bool
	// ID is the request id as canonical JSON, for finding its answer.
	ID []byte
	// SentID is the id with a number as the client wrote it, for messages
	// that name the request: a long number has no exact canonical form.
	SentID     []byte
	Args       *canonical.Value
	ArgsRecord *record.Args
	ClientName string
	// NextPage is set on a tools/list request that continues a listing.
	NextPage bool
}

// Headers are the 2026-07-28 request headers that mirror the body.
type Headers struct {
	Method, Name       string
	HasMethod, HasName bool
}

// Read reads one request. tooLarge says the body was cut at MaxBody.
func Read(httpMethod string, body []byte, tooLarge bool, h Headers) Message {
	switch httpMethod {
	case "GET", "DELETE":
		if len(body) > 0 || tooLarge {
			return unreadable("not_request")
		}
		if httpMethod == "GET" {
			return Message{Kind: Stream, Readable: true, Method: "GET", Op: OpStream, Protocol: true}
		}
		return Message{Kind: SessionEnd, Readable: true, Method: "DELETE", Op: OpSessionEnd, Protocol: true}
	case "POST":
	default:
		return unreadable("not_request")
	}
	if tooLarge {
		return unreadable("too_large")
	}
	v, err := canonical.Parse(body)
	switch {
	case errors.Is(err, canonical.ErrInvalidUTF8):
		return unreadable("invalid_utf8")
	case errors.Is(err, canonical.ErrDuplicateKey):
		return unreadable("duplicate_key")
	case err != nil:
		return unreadable("invalid_json")
	case v.FoldCollision():
		return unreadable("duplicate_key")
	case v.Kind() == canonical.Array:
		return unreadable("batch")
	case !v.IsObject():
		return unreadable("not_request")
	}
	if variant(v, envelopeNames) || variant(v.Get("params"), paramNames) {
		return unreadable("not_request")
	}
	if rpc := v.Get("jsonrpc"); rpc == nil || !rpc.IsString() || rpc.Str() != "2.0" {
		return unreadable("not_request")
	}
	id := v.Get("id")
	if id != nil && id.Kind() != canonical.String && id.Kind() != canonical.Number {
		return unreadable("not_request")
	}
	method := v.Get("method")
	if method == nil {
		if id != nil && (v.Get("result") != nil || v.Get("error") != nil) {
			return Message{Kind: Response, Readable: true, Method: "response", Op: OpResponse, Protocol: true}
		}
		return unreadable("not_request")
	}
	if !method.IsString() {
		return unreadable("not_request")
	}
	m := Message{Kind: Request, Readable: true, Method: method.Str()}
	if id == nil {
		m.Kind = Notification
	} else {
		m.ID, _ = canonical.EncodeLossy(id)
		if m.SentID = m.ID; id.Kind() == canonical.Number {
			m.SentID = []byte(id.Text())
		}
	}
	params := v.Get("params")
	if params != nil && !params.IsObject() {
		return unreadable("not_request")
	}
	if h.HasMethod && h.Method != m.Method {
		return unreadable("header_mismatch")
	}
	m.Op, m.Protocol = "rpc:"+m.Method, isProtocol(m.Method)
	name := ""
	switch m.Method {
	case "tools/call":
		n := params.Get("name")
		if n == nil || !n.IsString() || n.Str() == "" {
			return unreadable("not_request")
		}
		m.Op, name = n.Str(), n.Str()
		if args := params.Get("arguments"); args != nil {
			m.Args = args
			m.ArgsRecord = argsRecord(args)
		}
	case "tools/list":
		m.NextPage = params.Get("cursor") != nil
	case "initialize":
		if c := params.Get("clientInfo").Get("name"); c != nil && c.IsString() {
			m.ClientName = c.Str()
		}
	}
	if name == "" {
		if n := params.Get("name"); n != nil && n.IsString() {
			name = n.Str()
		} else if u := params.Get("uri"); u != nil && u.IsString() {
			name = u.Str()
		}
	}
	if h.HasName && decodeHeader(h.Name) != name {
		return unreadable("header_mismatch")
	}
	return m
}

var (
	envelopeNames = []string{"jsonrpc", "id", "method", "params", "result", "error"}
	paramNames    = []string{"name", "arguments", "uri"}
)

// variant reports whether obj has a member that is a case variant of one
// of names without being it: an upstream folding names would read it.
func variant(obj *canonical.Value, names []string) bool {
	if obj == nil || !obj.IsObject() {
		return false
	}
	for _, m := range obj.Members() {
		for _, n := range names {
			if m.Name != n && canonical.FoldKey(m.Name) == canonical.FoldKey(n) {
				return true
			}
		}
	}
	return false
}

func unreadable(reason string) Message {
	return Message{Kind: Request, Unreadable: reason}
}

var protocolMethods = map[string]bool{
	"initialize": true, "server/discover": true, "ping": true, "tools/list": true,
	"completion/complete": true, "logging/setLevel": true, "subscriptions/listen": true,
}

func isProtocol(method string) bool {
	return protocolMethods[method] || strings.HasPrefix(method, "notifications/")
}

// decodeHeader undoes the =?base64?…?= sentinel of MCP 2026-07-28. A
// sentinel that does not decode cannot equal any name.
func decodeHeader(v string) string {
	inner, ok := strings.CutPrefix(v, "=?base64?")
	if !ok {
		return v
	}
	inner, ok = strings.CutSuffix(inner, "?=")
	if !ok {
		return "\x00invalid"
	}
	b, err := base64.StdEncoding.DecodeString(inner)
	if err != nil {
		return "\x00invalid"
	}
	return string(b)
}

const maxShapeDepth = 8

func argsRecord(args *canonical.Value) *record.Args {
	r := &record.Args{Shape: Shape(args)}
	enc, err := canonical.Encode(args)
	if err != nil {
		r.Withheld = "number_not_exact"
		return r
	}
	r.SHA256 = record.HashOf(enc)
	return r
}

// Shape replaces every value with its type name (I-11). It keeps at most
// 256 members of an object and 4096 values in all, so a record stays
// small whatever the body.
func Shape(v *canonical.Value) any {
	budget := maxShapeNodes
	return shape(v, 0, &budget)
}

const (
	maxShapeMembers = 256
	maxShapeNodes   = 4096
)

func shape(v *canonical.Value, depth int, budget *int) any {
	*budget--
	if *budget < 0 {
		return "truncated"
	}
	switch v.Kind() {
	case canonical.String:
		return "string"
	case canonical.Number:
		return "number"
	case canonical.Bool:
		return "boolean"
	case canonical.Null:
		return "null"
	case canonical.Array:
		if depth >= maxShapeDepth {
			return "array"
		}
		if len(v.Items()) == 0 {
			return []any{}
		}
		return []any{shape(v.Items()[0], depth+1, budget)}
	}
	if depth >= maxShapeDepth {
		return "object"
	}
	out := map[string]any{}
	for i, m := range v.Members() {
		if i == maxShapeMembers {
			out["\u2026"] = fmt.Sprintf("%d more members", len(v.Members())-i)
			break
		}
		out[m.Name] = shape(m.Value, depth+1, budget)
	}
	return out
}
