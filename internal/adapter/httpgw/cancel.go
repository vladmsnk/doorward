package httpgw

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"regexp"

	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// closingCancels is the first MCP version in which a closed connection
// cancels a request sent over HTTP; earlier ones say it must not be read
// so.
const closingCancels = "2026-07-28"

var versionDate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// needsCancel reports whether the tool server must be told in words. A
// session exists only in earlier versions, whatever version is named.
func needsCancel(m message.Message, h http.Header) bool {
	if m.Kind != message.Request || m.SentID == nil || m.Method == "initialize" {
		return false
	}
	v := h.Get("Mcp-Protocol-Version")
	return h.Get("Mcp-Session-Id") != "" || !versionDate.MatchString(v) || v < closingCancels
}

// notUs are headers of the stopped request that would be wrong on the
// cancel message.
var notUs = []string{"Content-Length", "Content-Encoding", "Mcp-Method", "Mcp-Name", "Last-Event-Id", "Expect"}

// canceller keeps what the cancel message needs of a request, and nothing
// of its body: the request may wait for its answer for long.
func canceller(client *http.Client, up *http.Request, m message.Message) func(context.Context) string {
	bare := &http.Request{Method: http.MethodPost, URL: up.URL, Host: up.Host, Header: up.Header.Clone()}
	body := message.Cancelled(m)
	return func(ctx context.Context) string { return cancelMessage(ctx, client, bare, body) }
}

// cancelMessage tells the tool server to stop a request, with the
// session, version and credential the request had.
func cancelMessage(ctx context.Context, client *http.Client, stopped *http.Request, body []byte) string {
	req := stopped.Clone(ctx)
	req.Method, req.Body, req.GetBody, req.ContentLength = http.MethodPost, io.NopCloser(bytes.NewReader(body)), nil, int64(len(body))
	for _, h := range notUs {
		req.Header.Del(h)
	}
	req.Header.Set("Content-Type", "application/json")
	// The credential and the session are this server's alone.
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := direct.Do(req)
	if err != nil {
		return record.CancelFailed
	}
	_, _ = io.CopyN(io.Discard, resp.Body, 4<<10)
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return record.CancelFailed
	}
	return record.CancelSent
}
