// Package mcpclient calls MCP tools over Streamable HTTP. The guardian
// uses it to reach doorward's own tool server through the gateway.
package mcpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/app/guardian"
	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type Client struct {
	url  string
	name string
	auth func() (string, error)
	hc   *http.Client

	mu      sync.Mutex
	id      int
	session string
	started bool
}

// New calls the MCP endpoint at url with the bearer token token returns.
func New(url string, token func() (string, error), hc *http.Client) *Client {
	return &Client{url: url, name: "doorward-guardian", hc: hc, auth: func() (string, error) {
		tok, err := token()
		if err != nil || tok == "" {
			return "", err
		}
		return "Bearer " + tok, nil
	}}
}

// NewWith calls the MCP endpoint at url as the named client, with a whole
// Authorization header, none when it is empty.
func NewWith(url, name, authorization string, hc *http.Client) *Client {
	return &Client{url: url, name: name, hc: hc, auth: func() (string, error) { return authorization, nil }}
}

var ErrRefused = errors.New("mcpclient: the call was refused")

func (c *Client) post(ctx context.Context, msg map[string]any) ([]byte, http.Header, error) {
	body, _ := json.Marshal(msg)
	req, err := http.NewRequestWithContext(ctx, "POST", c.url, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
	auth, err := c.auth()
	if err != nil {
		return nil, nil, err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if c.session != "" {
		req.Header.Set("Mcp-Session-Id", c.session)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusAccepted {
		return nil, nil, fmt.Errorf("%w: HTTP %d", ErrRefused, resp.StatusCode)
	}
	return out, resp.Header, nil
}

func (c *Client) rpc(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.id++
	id := c.id
	body, h, err := c.post(ctx, map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	if s := h.Get("Mcp-Session-Id"); s != "" {
		c.session = s
	}
	sse := strings.HasPrefix(h.Get("Content-Type"), "text/event-stream")
	msg, _, found := message.Answer(body, sse, []byte(strconv.Itoa(id)))
	if !found {
		return nil, fmt.Errorf("mcpclient: no answer to %s", method)
	}
	var r struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(msg, &r); err != nil {
		return nil, err
	}
	if r.Error != nil {
		return nil, fmt.Errorf("%w: %s", ErrRefused, r.Error.Message)
	}
	return r.Result, nil
}

func (c *Client) start(ctx context.Context) error {
	if c.started {
		return nil
	}
	if _, err := c.rpc(ctx, "initialize", map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": c.name, "version": "1"}}); err != nil {
		return err
	}
	if _, _, err := c.post(ctx, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		return err
	}
	c.started = true
	return nil
}

// maxPages bounds a tool list whose cursor never ends.
const maxPages = 100

// List returns the tools the server offers, every page of them.
func (c *Client) List(ctx context.Context) ([]record.Tool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.start(ctx); err != nil {
		return nil, err
	}
	var tools []record.Tool
	params := map[string]any{}
	for range maxPages {
		res, err := c.rpc(ctx, "tools/list", params)
		if err != nil {
			return nil, err
		}
		page, err := catalog.ToolsFromAnswer(append(append([]byte(`{"result":`), res...), '}'))
		if err != nil {
			return nil, err
		}
		tools = catalog.Merge(tools, page)
		var next struct {
			Cursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(res, &next); err != nil {
			return nil, err
		}
		if next.Cursor == "" {
			return tools, nil
		}
		params["cursor"] = next.Cursor
	}
	return nil, fmt.Errorf("mcpclient: the tool list has more than %d pages", maxPages)
}

// Tool calls one tool and returns its structured content.
func (c *Client) Tool(ctx context.Context, name string, args any) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.start(ctx); err != nil {
		return nil, err
	}
	res, err := c.rpc(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return nil, err
	}
	var r struct {
		Structured json.RawMessage `json:"structuredContent"`
		IsError    bool            `json:"isError"`
		Content    []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(res, &r); err != nil {
		return nil, err
	}
	if r.IsError {
		text := ""
		if len(r.Content) > 0 {
			text = r.Content[0].Text
		}
		return nil, fmt.Errorf("%w: %s", ErrRefused, text)
	}
	return r.Structured, nil
}

// Tools are the doorward tool server's tools for the guardian.
type Tools struct{ C *Client }

func (t Tools) Recent(ctx context.Context, after int64) ([]record.Decision, int64, bool, error) {
	raw, err := t.C.Tool(ctx, "journal_recent", map[string]any{"after": after, "limit": 500})
	if err != nil {
		return nil, after, false, err
	}
	var out struct {
		Records []json.RawMessage `json:"records"`
		LastSeq int64             `json:"last_seq"`
		More    bool              `json:"more"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, after, false, err
	}
	recs := make([]record.Decision, 0, len(out.Records))
	for _, line := range out.Records {
		var d record.Decision
		if err := record.DecodeAs(line, &d); err != nil {
			return nil, after, false, fmt.Errorf("mcpclient: record does not verify: %w", err)
		}
		recs = append(recs, d)
	}
	return recs, out.LastSeq, out.More, nil
}

func (t Tools) Active(ctx context.Context) (*policy.State, error) {
	raw, err := t.C.Tool(ctx, "rules_active", map[string]any{})
	if err != nil {
		return nil, err
	}
	var out struct {
		Version string            `json:"version"`
		Modes   map[string]string `json:"modes"`
		Rules   []struct {
			ID      string      `json:"id"`
			Patch   string      `json:"patch"`
			Rule    policy.Rule `json:"rule"`
			Expires string      `json:"expires"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	s := policy.Genesis()
	s.Version = out.Version
	if out.Modes != nil {
		s.Modes = out.Modes
	}
	for _, r := range out.Rules {
		a := policy.Active{ID: r.ID, Patch: r.Patch, Rule: r.Rule}
		if r.Expires != "" {
			a.Expires, _ = time.Parse(time.RFC3339, r.Expires)
		}
		s.Rules = append(s.Rules, a)
	}
	return s, nil
}

func (t Tools) Pending(ctx context.Context) ([]patch.Patch, error) {
	raw, err := t.C.Tool(ctx, "proposals_pending", map[string]any{})
	if err != nil {
		return nil, err
	}
	var out struct {
		Patches []json.RawMessage `json:"patches"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	var list []patch.Patch
	for _, b := range out.Patches {
		if p, err := patch.Parse(b); err == nil {
			list = append(list, p)
		}
	}
	return list, nil
}

func (t Tools) Propose(ctx context.Context, payload []byte, jws string) (guardian.Result, error) {
	args := map[string]any{}
	if jws != "" {
		args["jws"] = jws
	} else {
		args["patch"] = json.RawMessage(payload)
	}
	raw, err := t.C.Tool(ctx, "propose_patch", args)
	if err != nil {
		return guardian.Result{}, err
	}
	var r guardian.Result
	return r, json.Unmarshal(raw, &r)
}
