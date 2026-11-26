package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/vladmsnk/doorward/internal/adapter/httpgw"
	"github.com/vladmsnk/doorward/internal/adapter/jwks"
	"github.com/vladmsnk/doorward/internal/adapter/pg"
	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/app/gateway"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/rules"
)

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func now() time.Time { return time.Now().UTC() }

// app is everything serve and the commands share.
type app struct {
	cfg   *Config
	db    *pg.DB
	j     *journal.Journal
	cat   *catalog.Catalog
	rules *rules.Rules
}

func open(ctx context.Context, cfg *Config) (*app, error) {
	dsn := os.Getenv(cfg.DatabaseURLEnv)
	if dsn == "" {
		return nil, fmt.Errorf("%s is not set", cfg.DatabaseURLEnv)
	}
	db, err := pg.Open(ctx, dsn)
	if err != nil {
		return nil, err
	}
	j := journal.New(db, now)
	cat, err := catalog.Load(ctx, j)
	if err != nil {
		db.Close()
		return nil, err
	}
	r, err := rules.Load(ctx, j, cat, db.Proposals(), rules.Config{Trust: cfg.trust(), Servers: cfg.serverNames(), ProposalTTL: cfg.proposalTTL()}, now)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &app{cfg: cfg, db: db, j: j, cat: cat, rules: r}, nil
}

// serve runs the gateway. ready, if set, gets the address of each
// listener once it listens.
func serve(ctx context.Context, cfg *Config, log *slog.Logger, ready func(map[string]string)) error {
	a, err := open(ctx, cfg)
	if err != nil {
		return err
	}
	defer a.db.Close()
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, ResponseHeaderTimeout: 60 * time.Second, MaxIdleConnsPerHost: 64}}
	var verifier gateway.Verifier
	issuer := ""
	if cfg.Identity != nil {
		issuer = cfg.Identity.Issuer
		verifier = jwks.New(issuer, cfg.Identity.JWKSURL, func(s string) string { return httpgw.Resource(cfg.PublicURL, s) }, client, now)
	}
	gw := gateway.New(a.j, a.cat, a.rules, verifier, now, newID)
	servers := map[string]httpgw.Server{}
	for _, s := range cfg.Servers {
		u, _ := url.Parse(s.Upstream)
		srv := httpgw.Server{Upstream: u}
		if s.CredentialEnv != "" {
			secret := os.Getenv(s.CredentialEnv)
			if secret == "" {
				return fmt.Errorf("server %s: %s is not set", s.Name, s.CredentialEnv)
			}
			srv.Credential = s.CredentialPrefix + secret
		}
		servers[s.Name] = srv
	}
	front := httpgw.New(gw, httpgw.Config{Servers: servers, PublicURL: cfg.PublicURL, Issuer: issuer, Client: client, Now: now, Health: a.db.Ping,
		Version: func() string { return a.rules.Current().Version }})
	return run(ctx, log, a, map[string]http.Handler{cfg.Listen: front}, ready)
}

// run serves each handler on its address until ctx ends, and refreshes
// the rule set so patches accepted by another instance take effect.
func run(ctx context.Context, log *slog.Logger, a *app, handlers map[string]http.Handler, ready func(map[string]string)) error {
	errs := make(chan error, len(handlers))
	var servers []*http.Server
	addrs := map[string]string{}
	for addr, h := range handlers {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, s := range servers {
				_ = s.Close()
			}
			return err
		}
		s := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
		servers = append(servers, s)
		log.Info("listening", "addr", ln.Addr().String())
		addrs[addr] = ln.Addr().String()
		go func() { errs <- s.Serve(ln) }()
	}
	if ready != nil {
		ready(addrs)
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case err := <-errs:
			if !errors.Is(err, http.ErrServerClosed) {
				return err
			}
		case <-tick.C:
			if err := a.rules.Refresh(ctx); err != nil {
				log.Error("rule set refresh failed", "err", err)
			}
			if err := a.cat.Refresh(ctx); err != nil {
				log.Error("catalog refresh failed", "err", err)
			}
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			for _, s := range servers {
				_ = s.Shutdown(shutdown)
			}
			return nil
		}
	}
}
