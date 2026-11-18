// Package mcpproxy is Mode A over HTTP: it forwards every request to the
// one configured upstream as it arrived, after handing a copy of its body
// over to be recorded. The rules are in spec/proxy.md.
package mcpproxy

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync/atomic"

	"github.com/vladmsnk/doorward/internal/app/observe"
)

type Recorder interface {
	Record(ctx context.Context, call observe.Call) (string, error)
}

type Config struct {
	Upstream     *url.URL
	MaxBodyBytes int64
	Recorder     Recorder
	Log          *slog.Logger
}

// forwardedHeaders are dropped by ReverseProxy before Rewrite runs; they
// are put back so that the upstream sees what the client sent.
var forwardedHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"}

func New(c Config) http.Handler {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Otherwise the transport adds Accept-Encoding and decompresses, and
	// the client gets other bytes than the upstream sent.
	transport.DisableCompression = true
	return &handler{
		config: c,
		proxy: &httputil.ReverseProxy{
			Rewrite: func(r *httputil.ProxyRequest) {
				// The destination is the configured upstream, whatever the
				// request names (P-2).
				r.SetURL(c.Upstream)
				for _, name := range forwardedHeaders {
					if values, ok := r.In.Header[name]; ok {
						r.Out.Header[name] = values
					}
				}
			},
			Transport:     transport,
			FlushInterval: -1,
			ErrorLog:      slog.NewLogLogger(c.Log.Handler(), slog.LevelError),
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
				c.Log.Error("the upstream did not answer", "error", err)
				http.Error(w, "doorward: the upstream did not answer", http.StatusBadGateway)
			},
		},
	}
}

type handler struct {
	config     Config
	proxy      *httputil.ReverseProxy
	unrecorded atomic.Int64
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		call, err := h.readBody(r)
		if err != nil {
			http.Error(w, "doorward: the request body could not be read", http.StatusBadRequest)
			return
		}
		call.Traceparent = r.Header.Get("Traceparent")
		call.Authorization, call.UserAgent = r.Header.Get("Authorization"), r.UserAgent()
		// Observe mode: a call whose record could not be written is
		// forwarded all the same (F-1). Nothing of the request is logged.
		if _, err := h.config.Recorder.Record(r.Context(), call); err != nil {
			h.config.Log.Error("a call is forwarded without a record", "error", err, "unrecorded_since_start", h.unrecorded.Add(1))
		}
	}
	h.proxy.ServeHTTP(w, r)
}

// readBody reads the body up to the limit and puts the same bytes back
// for forwarding (I-8). A longer body is not read to its end: what was
// read is put back in front of the rest.
func (h *handler) readBody(r *http.Request) (observe.Call, error) {
	read, err := io.ReadAll(io.LimitReader(r.Body, h.config.MaxBodyBytes+1))
	if err != nil {
		return observe.Call{}, err
	}
	if int64(len(read)) > h.config.MaxBodyBytes {
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(read), r.Body), r.Body}
		return observe.Call{TooLarge: true}, nil
	}
	r.Body = io.NopCloser(bytes.NewReader(read))
	return observe.Call{Body: read}, nil
}
