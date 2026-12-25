package main

import (
	"cmp"
	"context"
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
// configured. The returned function ends them. The end of ctx does not:
// requests run on while the servers drain.
func (a *app) askProvider(ctx context.Context, gw *gateway.Gateway, keys *jwks.Verifier, client *http.Client, log *slog.Logger) (stop func(), err error) {
	p, err := a.provider(gw, keys, client, log)
	if err != nil || p == (standing.Provider{}) {
		return func() {}, err
	}
	if p.Events != nil {
		// All of them, however many: a call that one covers must not pass.
		if err := p.Events.Read(ctx); err != nil {
			return nil, fmt.Errorf("read the recorded security events: %w", err)
		}
	}
	gw.WithProvider(p)
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	ends := []func(){cancel}
	if p.Tokens != nil {
		failing := outage{log: log, what: "token checks"}
		ends = append(ends, every(askEvery, func() {
			failing.report(ctx, cmp.Or(gw.CheckTokens(ctx), p.Tokens.Trouble()))
		}))
	}
	if p.Events != nil {
		ends = append(ends, readEvents(ctx, p.Events, log), listenForEvents(ctx, p.Events, log))
	}
	return func() {
		for _, end := range ends {
			end()
		}
	}, nil
}

func (a *app) provider(gw *gateway.Gateway, keys *jwks.Verifier, client *http.Client, log *slog.Logger) (p standing.Provider, err error) {
	if a.cfg.Identity == nil {
		return p, nil
	}
	if c := a.cfg.Identity.Introspection; c != nil {
		secret, err := secretFrom("identity.introspection", c.ClientSecretEnv)
		if err != nil {
			return p, err
		}
		p.Tokens = standing.NewIntrospection(introspect.New(c.URL, c.ClientID, secret, client), now)
	}
	if c := a.cfg.Identity.Events; c != nil {
		secret, err := secretFrom("identity.events", c.ClientSecretEnv)
		if err != nil {
			return p, err
		}
		src := ssf.New(ssf.Config{Issuer: a.cfg.Identity.Issuer, MetadataURL: c.MetadataURL, TokenURL: c.TokenURL, ClientID: c.ClientID, Secret: secret}, client, log)
		p.Events = standing.NewEvents(a.cfg.Identity.Issuer, src, keys, gw, a.urgent, now)
	}
	return p, nil
}

func secretFrom(what, env string) (string, error) {
	secret := os.Getenv(env)
	if secret == "" {
		return "", fmt.Errorf("%s: %s is not set", what, env)
	}
	return secret, nil
}

// readEvents goes on reading what other instances record.
func readEvents(ctx context.Context, events *standing.Events, log *slog.Logger) (stop func()) {
	failing := outage{log: log, what: "recorded security events"}
	return every(askEvery, func() {
		limited, cancel := context.WithTimeout(ctx, roundTime)
		defer cancel()
		failing.report(ctx, events.Read(limited))
	})
}

// listenForEvents asks once before it returns, so that the first calls
// are not refused for want of an answer.
func listenForEvents(ctx context.Context, events *standing.Events, log *slog.Logger) (stop func()) {
	failing := outage{log: log, what: "security events"}
	round := func() {
		limited, cancel := context.WithTimeout(ctx, roundTime)
		defer cancel()
		rejected, err := events.Round(limited)
		for _, r := range rejected {
			log.Warn("security event rejected, nothing was stopped for it", "id", r.ID, "err", r.Err)
		}
		failing.report(ctx, err)
	}
	round()
	return every(askEvery, round)
}

// outage logs an error that comes back every second when it begins, once
// a minute while it lasts, and when it is over. The end of ctx is none.
type outage struct {
	log   *slog.Logger
	what  string
	since time.Time
	said  time.Time
}

func (o *outage) report(ctx context.Context, err error) {
	switch {
	case ctx.Err() != nil:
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
