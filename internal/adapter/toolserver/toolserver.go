// Package toolserver is doorward's own MCP tool server, served behind the
// gateway as the server "doorward", so that a guardian reads and proposes
// only through recorded calls (R-11, spec/guardian.md).
package toolserver

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/vladmsnk/doorward/internal/adapter/httpgw"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/rules"
	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

const protocolVersion = "2025-11-25"

type Server struct {
	j       *journal.Journal
	rules   *rules.Rules
	props   rules.Proposals
	ttl     time.Duration
	now     func() time.Time
	secret  string
	version string
}

func New(j *journal.Journal, r *rules.Rules, props rules.Proposals, ttl time.Duration, now func() time.Time, secret, version string) *Server {
	return &Server{j: j, rules: r, props: props, ttl: ttl, now: now, secret: secret, version: version}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get(httpgw.InternalHeader)), []byte(s.secret)) != 1 {
		http.Error(w, "only through the doorward gateway", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, "unreadable", http.StatusBadRequest)
		return
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if v, err := canonical.Parse(body); err != nil || v.FoldCollision() || json.Unmarshal(body, &req) != nil {
		http.Error(w, "unreadable", http.StatusBadRequest)
		return
	}
	if req.ID == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	result, rpcErr := s.handle(r.Context(), req.Method, req.Params, r.Header.Get(httpgw.AgentHeader))
	out := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	if rpcErr != nil {
		out["error"] = rpcErr
	} else {
		out["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

var tools = []map[string]any{
	{"name": "journal_recent", "description": "Decision records after a seq, oldest first, at most limit (500). more is true when the limit stopped the page; this call's own record may be in it.",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
			"after": map[string]any{"type": "integer"}, "limit": map[string]any{"type": "integer"},
			"agent": map[string]any{"type": "string"}, "server": map[string]any{"type": "string"}}},
		"annotations": map[string]any{"readOnlyHint": true}},
	{"name": "rules_active", "description": "The rule set version and every rule in it, with expiry.",
		"inputSchema": map[string]any{"type": "object"}, "annotations": map[string]any{"readOnlyHint": true}},
	{"name": "proposals_pending", "description": "Proposals waiting for a signature, made within the proposal lifetime.",
		"inputSchema": map[string]any{"type": "object"}, "annotations": map[string]any{"readOnlyHint": true}},
	{"name": "propose_patch", "description": "Propose a patch for a person to sign, or submit one signed by a guardian key (jws).",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
			"patch": map[string]any{"type": "object"}, "jws": map[string]any{"type": "string"}}},
		"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false}},
}

func (s *Server) handle(ctx context.Context, method string, params json.RawMessage, agent string) (any, *rpcError) {
	switch method {
	case "initialize":
		return map[string]any{"protocolVersion": protocolVersion, "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{"name": "doorward", "version": s.version}}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": tools}, nil
	case "tools/call":
		var call struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(params, &call); err != nil {
			return nil, &rpcError{-32602, "invalid params"}
		}
		out, err := s.call(ctx, call.Name, call.Arguments, agent)
		if err != nil {
			return toolResult(map[string]any{"error": err.Error()}, true), nil
		}
		return toolResult(out, false), nil
	}
	return nil, &rpcError{-32601, "method not found"}
}

func toolResult(v any, isError bool) map[string]any {
	text, _ := json.Marshal(v)
	return map[string]any{"content": []any{map[string]any{"type": "text", "text": string(text)}}, "structuredContent": v, "isError": isError}
}

type errText string

func (e errText) Error() string { return string(e) }

func (s *Server) call(ctx context.Context, name string, args json.RawMessage, agent string) (any, error) {
	switch name {
	case "journal_recent":
		var a struct {
			After  int64  `json:"after"`
			Limit  int    `json:"limit"`
			Agent  string `json:"agent"`
			Server string `json:"server"`
		}
		if len(args) > 0 {
			if err := json.Unmarshal(args, &a); err != nil {
				return nil, errText("invalid arguments")
			}
		}
		if a.Limit <= 0 || a.Limit > 500 {
			a.Limit = 500
		}
		return s.recent(ctx, a.After, a.Limit, a.Agent, a.Server)
	case "rules_active":
		st := s.rules.Current()
		var list []map[string]any
		for _, r := range st.Rules {
			item := map[string]any{"id": r.ID, "patch": r.Patch, "rule": r.Rule}
			if !r.Expires.IsZero() {
				item["expires"] = r.Expires.UTC().Format("2006-01-02T15:04:05Z")
			}
			list = append(list, item)
		}
		return map[string]any{"version": st.Version, "rules": list, "modes": st.Modes}, nil
	case "proposals_pending":
		list, err := s.props.List(ctx)
		if err != nil {
			return nil, err
		}
		var out []json.RawMessage
		for _, p := range list {
			if p.Status == rules.StatusPending && s.now().Sub(p.Created) < s.ttl {
				out = append(out, json.RawMessage(p.Payload))
			}
		}
		return map[string]any{"patches": out}, nil
	case "propose_patch":
		var a struct {
			Patch json.RawMessage `json:"patch"`
			JWS   string          `json:"jws"`
		}
		if err := json.Unmarshal(args, &a); err != nil {
			return nil, errText("invalid arguments")
		}
		if a.JWS != "" {
			return s.rules.Submit(ctx, a.JWS)
		}
		if len(a.Patch) == 0 {
			return nil, errText("patch or jws is required")
		}
		proposer := agent
		if proposer == "" {
			proposer = "unknown agent"
		}
		return s.rules.Propose(ctx, a.Patch, proposer)
	}
	return nil, errText("unknown tool")
}

func (s *Server) recent(ctx context.Context, after int64, limit int, agent, server string) (any, error) {
	var lines []json.RawMessage
	last := after
	stop := errText("enough")
	err := s.j.Scan(ctx, after, []string{record.KindDecision}, func(line []byte) error {
		var d record.Decision
		if err := record.DecodeAs(line, &d); err != nil {
			return err
		}
		last = d.Seq
		if (agent == "" || d.Actor.Agent == agent) && (server == "" || d.Server == server) {
			lines = append(lines, json.RawMessage(line))
		}
		if len(lines) >= limit {
			return stop
		}
		return nil
	})
	if err != nil && !errors.Is(err, stop) {
		return nil, err
	}
	return map[string]any{"records": lines, "last_seq": last, "more": errors.Is(err, stop)}, nil
}
