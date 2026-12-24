package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/vladmsnk/doorward/internal/adapter/introspect"
	"github.com/vladmsnk/doorward/internal/adapter/jwks"
	"github.com/vladmsnk/doorward/internal/adapter/ssf"
	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/app/standing"
)

const (
	askEvery  = time.Second
	roundTime = 10 * time.Second
)

// askProvider starts the token checks and event polls that are
// configured. The returned function ends them.
func (a *app) askProvider(ctx context.Context, gw *gateway.Gateway, keys *jwks.Verifier, client *http.Client, log *slog.Logger) (stop func(), err error) {
	stop = func() {}
	if a.cfg.Identity == nil {
		return stop, nil
	}
	var p standing.Provider
	if c := a.cfg.Identity.Introspection; c != nil {
		secret, err := secretFrom("identity.introspection", c.ClientSecretEnv)
		if err != nil {
			return nil, err
		}
		p.Tokens = standing.NewIntrospection(introspect.New(c.URL, c.ClientID, secret, client), now)
	}
	if c := a.cfg.Identity.Events; c != nil {
		secret, err := secretFrom("identity.events", c.ClientSecretEnv)
		if err != nil {
			return nil, err
		}
		src := ssf.New(ssf.Config{Issuer: a.cfg.Identity.Issuer, MetadataURL: c.MetadataURL, TokenURL: c.TokenURL, ClientID: c.ClientID, Secret: secret}, client, log)
		p.Events = standing.NewEvents(a.cfg.Identity.Issuer, src, keys, gw, a.j, now)
	}
	if p == (standing.Provider{}) {
		return stop, nil
	}
	gw.WithProvider(p)
	if p.Tokens != nil {
		failing := outage{log: log, what: "token checks"}
		stop = every(askEvery, func() {
			err := gw.CheckTokens(ctx)
			if err == nil && p.Tokens.NeverActive() {
				err = errNeverActive
			}
			failing.report(err)
		})
	}
	if p.Events != nil {
		stopTokens := stop
		stopEvents := listenForEvents(ctx, p.Events, log)
		stop = func() { stopEvents(); stopTokens() }
	}
	return stop, nil
}

var errNeverActive = errors.New("the provider called every token inactive so far; if they are not revoked, its client for doorward may not ask about them (Keycloak: it must be in the token's audience)")

func secretFrom(what, env string) (string, error) {
	secret := os.Getenv(env)
	if secret == "" {
		return "", fmt.Errorf("%s: %s is not set", what, env)
	}
	return secret, nil
}

// listenForEvents asks once before it returns, so that the first calls
// are not refused for want of an answer.
func listenForEvents(ctx context.Context, events *standing.Events, log *slog.Logger) (stop func()) {
	failing := outage{log: log, what: "security events"}
	round := func() {
		ctx, cancel := context.WithTimeout(ctx, roundTime)
		defer cancel()
		rejected, err := events.Round(ctx)
		for _, r := range rejected {
			log.Warn("security event rejected, nothing was stopped for it", "id", r.ID, "err", r.Err)
		}
		failing.report(err)
	}
	round()
	return every(askEvery, round)
}

// outage logs an error that comes back every second when it begins, once
// a minute while it lasts, and when it is over.
type outage struct {
	log   *slog.Logger
	what  string
	since time.Time
	said  time.Time
}

func (o *outage) report(err error) {
	switch {
	case err == nil && !o.since.IsZero():
		o.log.Info(o.what+": work again", "after", time.Since(o.since).Round(time.Second).String())
		o.since, o.said = time.Time{}, time.Time{}
	case err != nil && time.Since(o.said) > time.Minute:
		if o.since.IsZero() {
			o.since = time.Now()
		}
		o.said = time.Now()
		o.log.Error(o.what+" fail", "since", o.since.UTC().Format(time.RFC3339), "err", err)
	}
}
