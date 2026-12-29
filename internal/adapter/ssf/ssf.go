// Package ssf polls a Shared Signals transmitter for security events
// (Shared Signals Framework 1.0, RFC 8936).
package ssf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/app/standing"
	"github.com/vladmsnk/doorward/internal/domain/identity"
)

const (
	pollDelivery = "urn:ietf:rfc:8936"
	scope        = "ssf.read ssf.manage"
	maxAnswer    = 4 << 20
	maxEvents    = 1000
	timeout      = 5 * time.Second
)

// Config says where the transmitter is and as whom to ask.
type Config struct {
	Issuer      string
	MetadataURL string
	TokenURL    string
	ClientID    string
	Secret      string
}

// Client is for one goroutine.
type Client struct {
	cfg  Config
	http *http.Client
	log  *slog.Logger

	token  string
	poll   string // empty: the stream's settings are to be read
	stream identity.Stream
	said   string // of the stream, in the log
	// fewer, if not 0, is how many events to ask for after an answer was
	// too long, until none are left.
	fewer int
}

// New does not connect. Secrets and events go to the configured addresses
// and to the metadata's host only, and no redirect is followed.
func New(cfg Config, client *http.Client, log *slog.Logger) *Client {
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{cfg: cfg, http: &direct, log: log}
}

type statusError struct {
	url    string
	status int
}

func (e statusError) Error() string { return fmt.Sprintf("ssf: %s answered %d", e.url, e.status) }

// Poll answers the last events and asks for more. It finds or creates the
// event stream first, and again when asked to or after a refused poll: the
// stream may have been changed or made anew.
func (c *Client) Poll(ctx context.Context, a standing.Answers) (standing.Batch, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if c.poll == "" || a.Reread {
		if err := c.connect(ctx); err != nil {
			return standing.Batch{}, err
		}
	}
	type refusal struct {
		Err         string `json:"err"`
		Description string `json:"description"`
	}
	ask := struct {
		Max     int                `json:"maxEvents"`
		Now     bool               `json:"returnImmediately"`
		Ack     []string           `json:"ack,omitempty"`
		SetErrs map[string]refusal `json:"setErrs,omitempty"`
	}{Max: maxEvents, Now: true, Ack: a.Done, SetErrs: map[string]refusal{}}
	if c.fewer != 0 {
		ask.Max = c.fewer
	}
	for id, err := range a.Refused {
		ask.SetErrs[id] = refusal{errorCode(err), err.Error()}
	}
	var got struct {
		Sets map[string]string `json:"sets"`
	}
	err := c.call(ctx, http.MethodPost, c.poll, ask, &got)
	if errors.As(err, new(statusError)) {
		c.poll = ""
	}
	if errors.Is(err, errTooLong) {
		c.fewer = max(1, ask.Max/2)
	}
	if err != nil {
		return standing.Batch{}, err
	}
	if len(got.Sets) == 0 {
		c.fewer = 0
	}
	return standing.Batch{Events: got.Sets, Stream: c.stream}, nil
}

var errTooLong = errors.New("ssf: the answer is too long")

// errorCode names a refusal as RFC 8935 section 2.4 does.
func errorCode(err error) string {
	switch {
	case errors.Is(err, identity.ErrIssuer):
		return "invalid_issuer"
	case errors.Is(err, identity.ErrAudience):
		return "invalid_audience"
	case errors.Is(err, identity.ErrKid), errors.Is(err, identity.ErrKeyType), errors.Is(err, identity.ErrAlg):
		return "invalid_key"
	case errors.Is(err, identity.ErrSignature):
		return "authentication_failed"
	default:
		return "invalid_request"
	}
}

type stream struct {
	ID       string          `json:"stream_id"`
	Issuer   string          `json:"iss"`
	Audience json.RawMessage `json:"aud"`
	// Delivered are the events the transmitter will send.
	Delivered []string `json:"events_delivered"`
	Delivery  struct {
		Method string `json:"method"`
		URL    string `json:"endpoint_url"`
	} `json:"delivery"`
	// Subjects is Keycloak's: whether people are included unasked.
	Subjects string `json:"default_subjects"`
}

// connect reads the metadata, then finds the client's event stream or
// creates it.
func (c *Client) connect(ctx context.Context) error {
	var meta struct {
		Issuer   string   `json:"issuer"`
		Streams  string   `json:"configuration_endpoint"`
		Critical []string `json:"critical_subject_members"`
		Subjects string   `json:"default_subjects"`
	}
	if err := c.call(ctx, http.MethodGet, c.cfg.MetadataURL, nil, &meta); err != nil {
		return err
	}
	if meta.Issuer != c.cfg.Issuer {
		return fmt.Errorf("ssf: the metadata is of issuer %q, not of %q", meta.Issuer, c.cfg.Issuer)
	}
	if err := c.sameHost(meta.Streams); err != nil {
		return err
	}
	var have []stream
	if err := c.call(ctx, http.MethodGet, meta.Streams, nil, &have); err != nil {
		return err
	}
	i := slices.IndexFunc(have, func(s stream) bool { return s.Delivery.Method == pollDelivery })
	if i < 0 && len(have) > 0 {
		return errors.New("ssf: the client's event stream is not one to poll")
	}
	var s stream
	if i >= 0 {
		s = have[i]
	} else if err := c.call(ctx, http.MethodPost, meta.Streams, map[string]any{
		"events_requested": slices.Sorted(maps.Keys(identity.EventTypes)),
		"delivery":         map[string]string{"method": pollDelivery},
		"description":      "doorward",
	}, &s); err != nil {
		return err
	}
	return c.use(s, meta.Critical, meta.Subjects)
}

func (c *Client) use(s stream, critical []string, subjects string) error {
	if s.Issuer != c.cfg.Issuer {
		return fmt.Errorf("ssf: the event stream is of issuer %q, not of %q", s.Issuer, c.cfg.Issuer)
	}
	if err := c.sameHost(s.Delivery.URL); err != nil {
		return err
	}
	audience, err := oneOrMore(s.Audience)
	if err != nil || len(audience) == 0 {
		return errors.New("ssf: the event stream names no audience")
	}
	missing := []string{}
	for uri, name := range identity.EventTypes {
		if !slices.Contains(s.Delivered, uri) {
			missing = append(missing, name)
		}
	}
	slices.Sort(missing)
	if len(missing) == len(identity.EventTypes) {
		return errors.New("ssf: the event stream delivers none of the events doorward acts on")
	}
	c.poll, c.stream = s.Delivery.URL, identity.Stream{Audience: audience, Critical: critical}
	said := fmt.Sprint(s.ID, audience, missing)
	if said == c.said {
		return nil
	}
	c.said = said
	c.log.Info("security events: connected", "stream", s.ID, "audience", audience, "not_delivered", missing)
	if s.Subjects != "" {
		subjects = s.Subjects
	}
	if strings.EqualFold(subjects, "NONE") {
		c.log.Warn("security events: the provider sends nothing about people who were not added to the stream (default_subjects is NONE)")
	}
	return nil
}

func oneOrMore(raw json.RawMessage) ([]string, error) {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}, nil
	}
	var many []string
	err := json.Unmarshal(raw, &many)
	return many, err
}

func (c *Client) sameHost(address string) error {
	want, _ := url.Parse(c.cfg.MetadataURL)
	got, err := url.Parse(address)
	if err != nil || got.Scheme != want.Scheme || got.Host != want.Host {
		return fmt.Errorf("ssf: %q is not on the metadata's host", address)
	}
	return nil
}

// call sends a request, with an access token for all but the metadata. A
// token refused once is renewed.
func (c *Client) call(ctx context.Context, method, address string, body, into any) error {
	for try := 0; ; try++ {
		if c.token == "" && address != c.cfg.MetadataURL {
			if err := c.login(ctx); err != nil {
				return err
			}
		}
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Content-Language", "en")
		} else {
			req.Body, req.ContentLength = nil, 0
		}
		if address != c.cfg.MetadataURL {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		err = c.do(req, into)
		var status statusError
		if try == 0 && errors.As(err, &status) && status.status == http.StatusUnauthorized {
			c.token = ""
			continue
		}
		return err
	}
}

func (c *Client) login(ctx context.Context) error {
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(url.QueryEscape(c.cfg.ClientID), url.QueryEscape(c.cfg.Secret))
	var got struct {
		Token string `json:"access_token"`
	}
	if err := c.do(req, &got); err != nil {
		return err
	}
	if got.Token == "" {
		return errors.New("ssf: the token endpoint sent no access token")
	}
	c.token = got.Token
	return nil
}

func (c *Client) do(req *http.Request, into any) error {
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return statusError{req.URL.Redacted(), resp.StatusCode}
	}
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	body := &io.LimitedReader{R: resp.Body, N: maxAnswer + 1}
	if err := json.NewDecoder(body).Decode(into); err != nil {
		if body.N == 0 {
			return errTooLong
		}
		return err
	}
	return nil
}
