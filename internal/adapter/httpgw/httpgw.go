// Package httpgw is the HTTP front of the gateway: it reads each request,
// asks the gateway use case, and forwards the exact bytes or answers the
// refusal (spec/gateway.md).
package httpgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// InternalHeader carries the secret that lets doorward's own tool server
// know a call came through the gateway. Incoming copies are removed.
const InternalHeader = "X-Doorward-Internal"

// AgentHeader tells doorward's own tool server which agent called it, as
// the gateway attributed the call. Incoming copies are removed.
const AgentHeader = "X-Doorward-Agent"

// TaskHeader carries what the agent's program was asked to do, as
// percent-encoded UTF-8, for a model that checks calls. The tool server
// does not get it.
const TaskHeader = "Doorward-Task"

type Server struct {
	Upstream *url.URL
	// Credential is the whole header value the upstream gets in enforce
	// mode, such as "Bearer …". Empty: none configured.
	Credential string
	// Observed: the upstream gets Credential in observe mode too (I-10a).
	Observed bool
	// Scopes get a client a token for this server; it learns them from
	// the 401 and the metadata.
	Scopes []string
	// Internal is set only for doorward's own tool server.
	Internal string
}

type Config struct {
	Servers   map[string]Server
	PublicURL string
	Issuer    string
	Client    *http.Client
	Now       func() time.Time
	Health    func(context.Context) error
	// Version gives the rule set version in force, shown by /healthz.
	Version func() string
}

type Handler struct {
	gw  *gateway.Gateway
	cfg Config
	mux *http.ServeMux
}

func New(gw *gateway.Gateway, cfg Config) *Handler {
	h := &Handler{gw: gw, cfg: cfg, mux: http.NewServeMux()}
	h.mux.HandleFunc("/mcp/{server}", h.mcp)
	h.mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp/{server}", h.metadata)
	h.mux.HandleFunc("GET /healthz", h.health)
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.mux.ServeHTTP(w, r) }

// Resource is the resource URL (RFC 8707 audience) of a server.
func Resource(publicURL, server string) string {
	return strings.TrimRight(publicURL, "/") + "/mcp/" + server
}

func (h *Handler) metadataURL(server string) string {
	return strings.TrimRight(h.cfg.PublicURL, "/") + "/.well-known/oauth-protected-resource/mcp/" + server
}

func (h *Handler) metadata(w http.ResponseWriter, r *http.Request) {
	server := r.PathValue("server")
	if _, ok := h.cfg.Servers[server]; !ok || h.cfg.Issuer == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	doc := map[string]any{
		"resource":                 Resource(h.cfg.PublicURL, server),
		"authorization_servers":    []string{h.cfg.Issuer},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "doorward: " + server,
	}
	if scopes := h.cfg.Servers[server].Scopes; len(scopes) > 0 {
		doc["scopes_supported"] = scopes
	}
	_ = json.NewEncoder(w).Encode(doc)
}

func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	if h.gw.Missed() > 0 || h.gw.Unwritten() > 0 || h.gw.RefusalsStuck() || (h.cfg.Health != nil && h.cfg.Health(r.Context()) != nil) {
		http.Error(w, "journal unavailable", http.StatusServiceUnavailable)
		return
	}
	version := ""
	if h.cfg.Version != nil {
		version = " rules " + h.cfg.Version()
	}
	_, _ = io.WriteString(w, "ok"+version+"\n")
}

func (h *Handler) mcp(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("server")
	srv, ok := h.cfg.Servers[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	r.Header.Del(InternalHeader)
	r.Header.Del(AgentHeader)
	if len(r.Header.Values("Authorization")) > 1 {
		http.Error(w, "doorward: more than one Authorization header", http.StatusBadRequest)
		return
	}
	task, err := taskOf(r.Header)
	if err != nil {
		http.Error(w, "doorward: "+err.Error(), http.StatusBadRequest)
		return
	}
	r.Header.Del(TaskHeader)
	body, tooLarge, err := readBody(r)
	if err != nil {
		http.Error(w, "doorward: cannot read request", http.StatusBadRequest)
		return
	}
	req := gateway.Request{
		Server: name, HTTPMethod: r.Method, Body: body, TooLarge: tooLarge,
		Headers:       headersOf(r.Header),
		Authorization: r.Header.Get("Authorization"), UserAgent: r.UserAgent(),
		SessionID: r.Header.Get("Mcp-Session-Id"),
		Task:      task,
		Resume:    r.Method == http.MethodGet && len(r.Header.Values("Last-Event-Id")) > 0,
		// Joined, several match no event that was given.
		LastEvent: strings.Join(r.Header.Values("Last-Event-Id"), ", "),
	}
	v := h.gw.Decide(r.Context(), req)
	if !v.Forward {
		h.refuse(w, name, req, v)
		return
	}
	var full io.Reader = bytes.NewReader(body)
	if tooLarge {
		full = io.MultiReader(bytes.NewReader(body), r.Body)
	}
	h.forward(w, r, name, srv, v, full, !tooLarge, int64(len(body)))
}

func (h *Handler) refuse(w http.ResponseWriter, server string, req gateway.Request, v gateway.Verdict) {
	if v.Unauthenticated {
		value := `Bearer resource_metadata="` + h.metadataURL(server) + `"`
		if identity.FromHeader(req.Authorization) != "" {
			value += `, error="invalid_token"`
		}
		if scopes := h.cfg.Servers[server].Scopes; len(scopes) > 0 {
			value += `, scope="` + strings.Join(scopes, " ") + `"`
		}
		w.Header().Set("WWW-Authenticate", value)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if len(v.Body) > 0 && v.Body[0] == '{' {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(v.Status)
	_, _ = w.Write(v.Body)
}

func readBody(r *http.Request) ([]byte, bool, error) {
	if r.Body == nil {
		return nil, false, nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, message.MaxBody+1))
	if err != nil {
		return nil, false, err
	}
	return b, len(b) > message.MaxBody, nil
}

func taskOf(h http.Header) (string, error) {
	values := h.Values(TaskHeader)
	if len(values) == 0 {
		return "", nil
	}
	task, err := url.PathUnescape(values[0])
	if len(values) > 1 || err != nil || !utf8.ValidString(task) {
		return "", errors.New("unreadable " + TaskHeader + " header")
	}
	return task, nil
}

func headersOf(h http.Header) message.Headers {
	var out message.Headers
	if v, ok := h["Mcp-Method"]; ok && len(v) > 0 {
		out.Method, out.HasMethod = v[0], true
	}
	if v, ok := h["Mcp-Name"]; ok && len(v) > 0 {
		out.Name, out.HasName = v[0], true
	}
	return out
}

var hopByHop = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func copyHeaders(dst, src http.Header) {
	drop := map[string]bool{}
	for _, h := range hopByHop {
		drop[h] = true
	}
	for _, v := range src.Values("Connection") {
		for _, f := range strings.Split(v, ",") {
			drop[http.CanonicalHeaderKey(strings.TrimSpace(f))] = true
		}
	}
	for k, vs := range src {
		if !drop[k] {
			dst[k] = append([]string(nil), vs...)
		}
	}
}

const maxInspect = 1 << 20

func (h *Handler) forward(w http.ResponseWriter, r *http.Request, name string, srv Server, v gateway.Verdict, body io.Reader, known bool, length int64) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	up, err := http.NewRequestWithContext(ctx, r.Method, srv.Upstream.String(), body)
	if err != nil {
		h.gw.Done(r.Context(), name, v, gateway.Outcome{Status: "error"})
		http.Error(w, "doorward: bad upstream", http.StatusBadGateway)
		return
	}
	copyHeaders(up.Header, r.Header)
	up.Header.Del("Host")
	if known {
		up.ContentLength = length
	}
	if (v.InjectCredential || srv.Observed) && srv.Credential != "" {
		up.Header.Set("Authorization", srv.Credential)
	}
	if srv.Internal != "" {
		up.Header.Set(InternalHeader, srv.Internal)
		up.Header.Set(AgentHeader, v.Agent)
	}
	c := newCall(w, cancel, v)
	c.session = up.Header.Get("Mcp-Session-Id")
	if cancellable(v.Message) {
		c.closing = closingCancels(up.Header)
		c.tell, c.keeps = canceller(h.cfg.Client, up, v.Message, c.where), sizeOf(v.Message, up.Header)
	}
	if c.tell != nil || r.Method == http.MethodGet || v.ChecksAnswer() || v.KeepsAnswer() {
		// Whoever cannot read the event ids does not know the rest when
		// it is asked for, nor what an answer holds.
		up.Header.Set("Accept-Encoding", "identity")
	}
	start := h.cfg.Now()
	out := gateway.Outcome{Status: record.StatusUnknown}
	defer func() {
		c.detach()
		out.Elapsed = h.cfg.Now().Sub(start)
		h.gw.Done(context.WithoutCancel(r.Context()), name, v, out)
	}()
	c.attach()
	h.gw.Track(v, c)
	if c.send() {
		h.exchange(w, up, c, v, &out)
	}
	if !c.finish() {
		out.Status = record.StatusUnknown
		c.answer(w, c.why())
	}
	if held := c.held(); held > 0 {
		out.Status, out.Held = record.StatusUnknown, held
	}
}

// exchange sends the request, passes the answer on and notes the outcome.
func (h *Handler) exchange(w http.ResponseWriter, up *http.Request, c *call, v gateway.Verdict, out *gateway.Outcome) {
	var arrived atomic.Bool
	trace := &httptrace.ClientTrace{WroteRequest: func(i httptrace.WroteRequestInfo) { arrived.Store(i.Err == nil) }}
	resp, err := following(h.cfg.Client, c.moved).Do(up.WithContext(httptrace.WithClientTrace(up.Context(), trace)))
	if err != nil {
		if arrived.Load() {
			c.breaks()
		}
		if c.finish() {
			http.Error(w, "doorward: upstream unreachable", http.StatusBadGateway)
		}
		return
	}
	defer func() { _ = resp.Body.Close() }()
	c.begin(resp)
	seen := &bounded{}
	var held *hold
	pass := edit(asItIs)
	if v.Holds() && resp.StatusCode < 400 {
		held = h.hold(v, resp)
		pass = held.edit
	}
	complete := c.relay(w, resp, seen, pass)
	out.HTTP, out.SessionID = resp.StatusCode, resp.Header.Get("Mcp-Session-Id")
	if held != nil {
		out.Answer = held.found
	}
	if !complete {
		return
	}
	out.Status = "ok"
	if resp.StatusCode >= 400 {
		out.Status = "error"
		return
	}
	if v.Message.Kind != message.Request || v.Message.ID == nil {
		return
	}
	sse := strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream")
	if v.ChecksAnswer() && !v.Holds() {
		out.Answer = h.looked(v, seen, sse)
	}
	if msg, isErr, found := message.Answer(seen.Bytes(), sse, v.Message.ID); found {
		if isErr {
			out.Status = "error"
		} else if v.Message.Method == "tools/list" {
			out.ToolList = msg
		}
		h.gw.Answered(v, msg)
	}
}

// bounded keeps the first maxInspect bytes written to it.
type bounded struct {
	bytes.Buffer
	cut bool
}

func (b *bounded) Write(p []byte) (int, error) {
	b.cut = b.cut || len(p) > maxInspect-b.Len()
	if room := maxInspect - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}
