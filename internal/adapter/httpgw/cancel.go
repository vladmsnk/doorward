package httpgw

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"

	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// firstClosing is the first MCP version in which a closed connection
// cancels a request sent over HTTP; earlier ones say it must not be read
// so.
const firstClosing = "2026-07-28"

var versionDate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// cancellable reports whether MCP lets a request be cancelled in words.
func cancellable(m message.Message) bool {
	return m.Kind == message.Request && m.SentID != nil && m.Method != "initialize"
}

// closingCancels reports whether closing the connection is enough, by the
// version named. A session exists only in earlier versions.
func closingCancels(h http.Header) bool {
	v := h.Get("Mcp-Protocol-Version")
	return h.Get("Mcp-Session-Id") == "" && versionDate.MatchString(v) && v >= firstClosing
}

// notUs are headers of the stopped request that would be wrong on the
// cancel message.
var notUs = []string{"Content-Length", "Content-Encoding", "Mcp-Method", "Mcp-Name", "Last-Event-Id", "Expect"}

// sizeOf is what a waiting request and its cancel message take at most.
func sizeOf(m message.Message, h http.Header) int64 {
	n := 4<<10 + len(m.ID) + 3*len(m.SentID)
	for k, vs := range h {
		for _, v := range vs {
			n += len(k) + len(v)
		}
	}
	return int64(n)
}

// canceller keeps what the cancel message needs of a request, and nothing
// of its body: the request may wait for its answer for long.
// where is asked where the tool server sent the request on to, if it did.
func canceller(client *http.Client, up *http.Request, m message.Message, where func() *url.URL) func(context.Context) string {
	bare := &http.Request{Method: http.MethodPost, URL: up.URL, Host: up.Host, Header: up.Header.Clone()}
	body := message.Cancelled(m)
	return func(ctx context.Context) string {
		if to := where(); to != nil && to.Scheme == bare.URL.Scheme && to.Host == bare.URL.Host {
			bare.URL = to
		}
		return cancelMessage(ctx, client, bare, body)
	}
}

// following is the client with news of every redirect it follows.
func following(client *http.Client, moved func(*url.URL)) *http.Client {
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("httpgw: stopped after 10 redirects")
		}
		if client.CheckRedirect != nil {
			if err := client.CheckRedirect(req, via); err != nil {
				return err
			}
		}
		moved(req.URL)
		return nil
	}
	return &c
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
