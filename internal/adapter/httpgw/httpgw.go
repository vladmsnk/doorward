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
	"net/url"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/message"
)

// InternalHeader carries the secret that lets doorward's own tool server
// know a call came through the gateway. Incoming copies are removed.
const InternalHeader = "X-Doorward-Internal"

// AgentHeader tells doorward's own tool server which agent called it, as
// the gateway attributed the call. Incoming copies are removed.
const AgentHeader = "X-Doorward-Agent"

type Server struct {
	Upstream *url.URL
	// Credential is the whole header value the upstream gets in enforce
	// mode, such as "Bearer …". Empty: none configured.
	Credential string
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
	_ = json.NewEncoder(w).Encode(map[string]any{
		"resource":                 Resource(h.cfg.PublicURL, server),
		"authorization_servers":    []string{h.cfg.Issuer},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "doorward: " + server,
	})
}

func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	if h.gw.Missed() > 0 || (h.cfg.Health != nil && h.cfg.Health(r.Context()) != nil) {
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
	target := *srv.Upstream
	up, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), body)
	if err != nil {
		http.Error(w, "doorward: bad upstream", http.StatusBadGateway)
		return
	}
	copyHeaders(up.Header, r.Header)
	up.Header.Del("Host")
	if known {
		up.ContentLength = length
	}
	if v.InjectCredential && srv.Credential != "" {
		up.Header.Set("Authorization", srv.Credential)
	}
	if srv.Internal != "" {
		up.Header.Set(InternalHeader, srv.Internal)
		up.Header.Set(AgentHeader, v.Agent)
	}
	start := h.cfg.Now()
	resp, err := h.cfg.Client.Do(up) //nolint:gosec // the URL is the configured upstream; a request cannot choose it (P-2)
	if err != nil {
		http.Error(w, "doorward: upstream unreachable", http.StatusBadGateway)
		h.gw.Done(context.WithoutCancel(r.Context()), name, v, gateway.Outcome{Status: "unknown", Elapsed: h.cfg.Now().Sub(start)})
		return
	}
	defer func() { _ = resp.Body.Close() }()
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	var seen bytes.Buffer
	inspect := v.Message.Kind == message.Request && v.Message.ID != nil
	complete := stream(w, resp.Body, &seen, inspect)
	out := gateway.Outcome{Status: "ok", HTTP: resp.StatusCode, Elapsed: h.cfg.Now().Sub(start), SessionID: resp.Header.Get("Mcp-Session-Id")}
	switch {
	case !complete:
		out.Status = "unknown"
	case resp.StatusCode >= 400:
		out.Status = "error"
	case inspect:
		sse := strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream")
		if msg, isErr, found := message.Answer(seen.Bytes(), sse, v.Message.ID); found {
			if isErr {
				out.Status = "error"
			} else if v.Message.Method == "tools/list" {
				out.ToolList = msg
			}
		}
	}
	h.gw.Done(context.WithoutCancel(r.Context()), name, v, out)
}

// stream copies the answer as it arrives, flushing each chunk, and keeps
// a bounded copy when asked.
func stream(w http.ResponseWriter, src io.Reader, seen *bytes.Buffer, keep bool) bool {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if keep && seen.Len() < maxInspect {
				seen.Write(buf[:min(n, maxInspect-seen.Len())])
			}
			if _, werr := w.Write(buf[:n]); werr != nil {
				return false
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if errors.Is(err, io.EOF) {
			return true
		}
		if err != nil {
			return false
		}
	}
}
