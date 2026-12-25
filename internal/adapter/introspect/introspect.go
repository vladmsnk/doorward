// Package introspect asks an identity provider whether a token is active
// (RFC 7662).
package introspect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

const maxAnswer = 1 << 20

type Client struct {
	url, id, secret string
	http            *http.Client
}

// New asks at url with client credentials. The token and the credentials
// go to that address only: redirects are not followed.
func New(url, id, secret string, client *http.Client) *Client {
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{url: url, id: id, secret: secret, http: &direct}
}

var errAnswer = errors.New("introspect: the answer does not say whether the token is active")

// Active returns an error for anything but a clear yes or no.
func (c *Client) Active(ctx context.Context, token string) (bool, error) {
	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, strings.NewReader(form.Encode()))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	// RFC 6749 section 2.3.1: both are form-encoded first.
	req.SetBasicAuth(url.QueryEscape(c.id), url.QueryEscape(c.secret))
	resp, err := c.http.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("introspect: status %d", resp.StatusCode)
	}
	if kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); kind != "application/json" {
		return false, errAnswer
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return false, err
	}
	v, err := canonical.Parse(body)
	if err != nil || !v.IsObject() {
		return false, errAnswer
	}
	active := v.Get("active")
	if active == nil || active.Kind() != canonical.Bool {
		return false, errAnswer
	}
	return active.Bool(), nil
}
