package mcpproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/vladmsnk/doorward/internal/app/observe"
)

const secret = "s3cr3t-token-value"

// client sends requests as written: Go's default transport would add
// Accept-Encoding and decompress the answer.
var client = &http.Transport{DisableCompression: true}

type seen struct {
	Method, Path, Query, Host string
	Header                    http.Header
	Body                      []byte
}

// upstream records what reaches it and answers with a fixed JSON body.
type upstream struct {
	mu       sync.Mutex
	requests []seen
	server   *httptest.Server
}

func newUpstream(t *testing.T, handler http.HandlerFunc) *upstream {
	t.Helper()
	u := &upstream{}
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.requests = append(u.requests, seen{r.Method, r.URL.Path, r.URL.RawQuery, r.Host, r.Header.Clone(), body})
		u.mu.Unlock()
		if handler != nil {
			handler(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "session-1")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`)
	}))
	t.Cleanup(u.server.Close)
	return u
}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.requests)
}

func (u *upstream) last(t *testing.T) seen {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.requests) == 0 {
		t.Fatal("nothing reached the upstream")
	}
	return u.requests[len(u.requests)-1]
}

type recorder struct {
	mu           sync.Mutex
	calls        []observe.Call
	upstreamHits []int
	upstream     *upstream
	fail         error
}

func (r *recorder) Record(_ context.Context, call observe.Call) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, call)
	if r.upstream != nil {
		r.upstreamHits = append(r.upstreamHits, r.upstream.count())
	}
	return "att_1", r.fail
}

type fixture struct {
	upstream *upstream
	recorder *recorder
	log      *bytes.Buffer
	url      string
}

func start(t *testing.T, basePath string, maxBody int64, handler http.HandlerFunc) *fixture {
	t.Helper()
	f := &fixture{upstream: newUpstream(t, handler), log: &bytes.Buffer{}}
	f.recorder = &recorder{upstream: f.upstream}
	target, err := url.Parse(f.upstream.server.URL + basePath)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(New(Config{
		Upstream:     target,
		MaxBodyBytes: maxBody,
		Recorder:     f.recorder,
		Log:          slog.New(slog.NewTextHandler(f.log, nil)),
	}))
	t.Cleanup(proxy.Close)
	f.url = proxy.URL
	return f
}

func post(t *testing.T, target, body string, header http.Header) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range header {
		req.Header[name] = values
	}
	res, err := client.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

const toolCall = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pay","arguments":{ "amount" : 1.20e3 }}}`

func TestRequestReachesTheUpstreamUnchanged(t *testing.T) {
	f := start(t, "/base", 1<<20, nil)
	res := post(t, f.url+"/mcp?session=a%20b", toolCall, http.Header{
		"Authorization":        {"Bearer " + secret},
		"Content-Type":         {"application/json"},
		"Accept":               {"application/json, text/event-stream"},
		"Mcp-Protocol-Version": {"2025-11-25"},
		"Traceparent":          {"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
		"X-Forwarded-For":      {"203.0.113.7"},
		"X-Custom":             {"one", "two"},
		"User-Agent":           {"test-client/1.0"},
	})
	answer, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || string(answer) != `{"jsonrpc":"2.0","id":7,"result":{"ok":true}}` || res.Header.Get("Mcp-Session-Id") != "session-1" {
		t.Errorf("answer %d %q %v", res.StatusCode, answer, res.Header)
	}

	got := f.upstream.last(t)
	if string(got.Body) != toolCall {
		t.Errorf("body\ngot  %s\nwant %s", got.Body, toolCall)
	}
	if got.Path != "/base/mcp" || got.Query != "session=a%20b" {
		t.Errorf("path %q, query %q", got.Path, got.Query)
	}
	for name, want := range map[string][]string{
		"Authorization":        {"Bearer " + secret},
		"Accept":               {"application/json, text/event-stream"},
		"Mcp-Protocol-Version": {"2025-11-25"},
		"X-Forwarded-For":      {"203.0.113.7"},
		"X-Custom":             {"one", "two"},
	} {
		if fmt.Sprint(got.Header[name]) != fmt.Sprint(want) {
			t.Errorf("%s: %v, want %v", name, got.Header[name], want)
		}
	}
	if _, added := got.Header["Accept-Encoding"]; added {
		t.Errorf("Accept-Encoding was added: %v", got.Header["Accept-Encoding"])
	}

	call := f.recorder.calls[0]
	if string(call.Body) != toolCall || call.TooLarge || call.Traceparent != "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" {
		t.Errorf("recorded call: body %q, too large %v, traceparent %q", call.Body, call.TooLarge, call.Traceparent)
	}
	if call.Authorization != "Bearer "+secret || call.UserAgent != "test-client/1.0" {
		t.Errorf("the request's claims did not reach the use case: user agent %q", call.UserAgent)
	}
}

func TestRecordComesBeforeForwarding(t *testing.T) {
	f := start(t, "", 1<<20, nil)
	post(t, f.url+"/mcp", toolCall, nil)
	if len(f.recorder.upstreamHits) != 1 || f.recorder.upstreamHits[0] != 0 {
		t.Errorf("the upstream had been reached %v times when the call was recorded", f.recorder.upstreamHits)
	}
	if f.upstream.count() != 1 {
		t.Errorf("%d requests reached the upstream", f.upstream.count())
	}
}

func TestUnreadableBodiesAreForwardedUntouched(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":         `{"jsonrpc":"2.0",`,
		"duplicate member": `{"jsonrpc":"2.0","id":1,"method":"a","method":"b"}`,
		"invalid UTF-8":    "{\"m\":\"\xff\"}",
		"a batch":          `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
		"empty":            ``,
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t, "", 1<<20, nil)
			res := post(t, f.url+"/mcp", body, nil)
			if res.StatusCode != http.StatusOK {
				t.Errorf("status %d", res.StatusCode)
			}
			if got := f.upstream.last(t); string(got.Body) != body {
				t.Errorf("forwarded %q, want %q", got.Body, body)
			}
			if string(f.recorder.calls[0].Body) != body {
				t.Errorf("recorded %q, want %q", f.recorder.calls[0].Body, body)
			}
		})
	}
}

func TestBodyOverTheLimitIsForwardedWhole(t *testing.T) {
	f := start(t, "", 64, nil)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"upload","arguments":{"data":"` + strings.Repeat("x", 5000) + `"}}}`
	post(t, f.url+"/mcp", body, nil)
	if got := f.upstream.last(t); string(got.Body) != body {
		t.Errorf("forwarded %d bytes, want %d", len(got.Body), len(body))
	}
	if call := f.recorder.calls[0]; !call.TooLarge || call.Body != nil {
		t.Errorf("recorded call: too large %v, %d bytes", call.TooLarge, len(call.Body))
	}

	exact := strings.Repeat("y", 64)
	post(t, f.url+"/mcp", exact, nil)
	if call := f.recorder.calls[1]; call.TooLarge || string(call.Body) != exact {
		t.Errorf("a body of exactly the limit: too large %v, %q", call.TooLarge, call.Body)
	}
}

func TestCallIsForwardedWhenItsRecordFails(t *testing.T) {
	f := start(t, "", 1<<20, nil)
	f.recorder.fail = errors.New("disk full")
	for range 2 {
		res := post(t, f.url+"/mcp", toolCall, http.Header{"Authorization": {"Bearer " + secret}})
		if res.StatusCode != http.StatusOK {
			t.Errorf("status %d", res.StatusCode)
		}
	}
	if f.upstream.count() != 2 {
		t.Errorf("%d requests upstream, want 2", f.upstream.count())
	}
	log := f.log.String()
	if !strings.Contains(log, "forwarded without a record") || !strings.Contains(log, "disk full") {
		t.Errorf("log: %s", log)
	}
	if !strings.Contains(log, "unrecorded_since_start=1") || !strings.Contains(log, "unrecorded_since_start=2") {
		t.Errorf("the log does not count the calls without a record: %s", log)
	}
}

func TestOtherMethodsAreForwardedWithoutARecord(t *testing.T) {
	f := start(t, "", 1<<20, nil)
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		req, _ := http.NewRequest(method, f.url+"/mcp", nil)
		req.Header.Set("Mcp-Session-Id", "session-1")
		res, err := client.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if got := f.upstream.last(t); got.Method != method || got.Header.Get("Mcp-Session-Id") != "session-1" {
			t.Errorf("%s reached the upstream as %s %v", method, got.Method, got.Header)
		}
	}
	if len(f.recorder.calls) != 0 {
		t.Errorf("%d records", len(f.recorder.calls))
	}
}

func TestAnswerStreamsAsItArrives(t *testing.T) {
	release := make(chan struct{})
	f := start(t, "", 1<<20, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "data: second\n\n")
	})
	defer close(release)
	res := post(t, f.url+"/mcp", toolCall, nil)
	first := make([]byte, len("data: first\n\n"))
	if _, err := io.ReadFull(res.Body, first); err != nil || string(first) != "data: first\n\n" {
		t.Fatalf("first event %q (%v): the answer was held back", first, err)
	}
	if res.Header.Get("Content-Type") != "text/event-stream" {
		t.Errorf("content type %q", res.Header.Get("Content-Type"))
	}
}

func TestRequestCannotChooseTheDestination(t *testing.T) {
	f := start(t, "", 1<<20, nil)
	other := newUpstream(t, nil)
	req, _ := http.NewRequest(http.MethodPost, f.url+"/mcp", strings.NewReader(toolCall))
	req.Host = strings.TrimPrefix(other.server.URL, "http://")
	req.Header.Set("X-Forwarded-Host", req.Host)
	res, err := client.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if other.count() != 0 || f.upstream.count() != 1 {
		t.Errorf("configured upstream got %d, the named host got %d", f.upstream.count(), other.count())
	}
	if got := f.upstream.last(t); got.Host != strings.TrimPrefix(f.upstream.server.URL, "http://") {
		t.Errorf("Host %q reached the upstream", got.Host)
	}
}

func TestUpstreamStatusAndErrorsPassThrough(t *testing.T) {
	f := start(t, "", 1<<20, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://tools.example/.well-known/oauth-protected-resource"`)
		http.Error(w, "no token", http.StatusUnauthorized)
	})
	res := post(t, f.url+"/mcp", toolCall, nil)
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "no token") || !strings.Contains(res.Header.Get("WWW-Authenticate"), "tools.example") {
		t.Errorf("answer %d %q %v", res.StatusCode, body, res.Header)
	}
}

func TestCompressedAnswerIsNotUnpacked(t *testing.T) {
	packed := []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x01, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	f := start(t, "", 1<<20, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(packed)
	})
	res := post(t, f.url+"/mcp", toolCall, http.Header{"Accept-Encoding": {"gzip"}})
	body, _ := io.ReadAll(res.Body)
	if res.Header.Get("Content-Encoding") != "gzip" || !bytes.Equal(body, packed) {
		t.Errorf("answer %q with encoding %q", body, res.Header.Get("Content-Encoding"))
	}
	if got := f.upstream.last(t).Header["Accept-Encoding"]; fmt.Sprint(got) != "[gzip]" {
		t.Errorf("Accept-Encoding %v reached the upstream", got)
	}
}

type brokenBody struct{}

func (brokenBody) Read([]byte) (int, error) { return 0, errors.New("connection reset") }
func (brokenBody) Close() error             { return nil }

func TestBodyThatCannotBeReadIsNeitherRecordedNorForwarded(t *testing.T) {
	f := start(t, "", 1<<20, nil)
	target, _ := url.Parse(f.upstream.server.URL)
	handler := New(Config{Upstream: target, MaxBodyBytes: 1 << 20, Recorder: f.recorder, Log: slog.New(slog.NewTextHandler(f.log, nil))})
	req := httptest.NewRequest(http.MethodPost, "/mcp", brokenBody{})
	answer := httptest.NewRecorder()
	handler.ServeHTTP(answer, req)
	if answer.Code != http.StatusBadRequest || len(f.recorder.calls) != 0 || f.upstream.count() != 0 {
		t.Errorf("status %d, %d records, %d requests upstream", answer.Code, len(f.recorder.calls), f.upstream.count())
	}
}

func TestUpstreamDown(t *testing.T) {
	f := start(t, "", 1<<20, nil)
	f.upstream.server.Close()
	res := post(t, f.url+"/mcp", toolCall, http.Header{"Authorization": {"Bearer " + secret}})
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusBadGateway || string(body) != "doorward: the upstream did not answer\n" {
		t.Errorf("answer %d %q", res.StatusCode, body)
	}
	if len(f.recorder.calls) != 1 {
		t.Errorf("%d records, want the call recorded before forwarding failed", len(f.recorder.calls))
	}
}

// No credential and no argument value reaches a log line, on any path
// that logs (I-10).
func TestNothingOfARequestIsLogged(t *testing.T) {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"iban":"DE02120300000000202051"}}}`
	header := http.Header{"Authorization": {"Bearer " + secret}, "Cookie": {"sid=" + secret}}

	failing := start(t, "", 1<<20, nil)
	failing.recorder.fail = errors.New("disk full")
	post(t, failing.url+"/mcp?token="+secret, body, header)

	down := start(t, "", 1<<20, nil)
	down.upstream.server.Close()
	post(t, down.url+"/mcp?token="+secret, body, header)

	for _, f := range []*fixture{failing, down} {
		if f.log.Len() == 0 {
			t.Error("nothing was logged on a failure")
		}
		for _, private := range []string{secret, "DE02120300000000202051", "iban"} {
			if strings.Contains(f.log.String(), private) {
				t.Errorf("the log holds %q: %s", private, f.log)
			}
		}
	}
}
