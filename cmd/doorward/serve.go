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
	"time"

	"github.com/vladmsnk/doorward/internal/adapter/httpgw"
	"github.com/vladmsnk/doorward/internal/adapter/jwks"
	"github.com/vladmsnk/doorward/internal/adapter/lookup"
	"github.com/vladmsnk/doorward/internal/adapter/pg"
	"github.com/vladmsnk/doorward/internal/adapter/toolserver"
	"github.com/vladmsnk/doorward/internal/adapter/webui"
	"github.com/vladmsnk/doorward/internal/app/audit"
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
	cfg *Config
	db  *pg.DB
	j   *journal.Journal
	// urgent is the journal for what a withdrawal needs.
	urgent *journal.Journal
	cat    *catalog.Catalog
	rules  *rules.Rules
}

func open(ctx context.Context, cfg *Config) (*app, error) {
	dsn, err := secretFor("database", cfg.DatabaseURLEnv)
	if err != nil {
		return nil, err
	}
	db, err := pg.Open(ctx, dsn)
	if err != nil {
		return nil, err
	}
	j, urgent := journal.New(db, now), journal.New(db.Urgent(), now)
	cat, err := catalog.Load(ctx, j)
	if err != nil {
		db.Close()
		return nil, err
	}
	r, err := rules.Load(ctx, urgent, cat, db.Proposals(), rules.Config{Decisions: j, Trust: cfg.trust(), Servers: cfg.serverNames(), ProposalTTL: cfg.proposalTTL(), RequireVerified: cfg.Identity != nil}, now)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &app{cfg: cfg, db: db, j: j, urgent: urgent, cat: cat, rules: r}, nil
}

// serve runs the gateway and the pages. ready, if set, gets the address
// of each listener once it listens.
func serve(ctx context.Context, cfg *Config, log *slog.Logger, ready func(map[string]string)) error {
	a, err := open(ctx, cfg)
	if err != nil {
		return err
	}
	defer a.db.Close()
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, ResponseHeaderTimeout: 60 * time.Second, MaxIdleConnsPerHost: 64}}
	var verifier gateway.Verifier
	var keys *jwks.Verifier
	issuer := ""
	if cfg.Identity != nil {
		issuer = cfg.Identity.Issuer
		keys = jwks.New(issuer, cfg.Identity.JWKSURL, cfg.audience, client, now)
		keys.NameAgentsBy(cfg.Identity.AgentClaim)
		verifier = &explaining{Verifier: keys, issuer: issuer, audience: cfg.audience, agentClaim: cfg.Identity.AgentClaim, log: log, now: now, said: map[string]time.Time{}}
	}
	gw := gateway.New(a.j, a.cat, a.rules, verifier, now, newID)
	if cfg.Identity != nil {
		gw.NameBy(cfg.Identity.names())
	}
	gw.ReadTexts(textReaders())
	if cfg.Checker != nil {
		review, err := cfg.Checker.review()
		if err != nil {
			return err
		}
		gw.ReviewWith(review)
	}
	gw.RecordStopsIn(a.urgent)
	defer gw.RefuseFirst(func(waiting int, err error) {
		log.Error("refusals wait for the journal", "count", waiting, "err", err)
	})()
	gw.AlwaysEnforce(ToolServer)
	a.rules.OnChange(gw.RulesChanged)
	flush := func() { flushStops(ctx, gw, log) }
	// Once more at the end, after the stops under way: waiting records are
	// lost with the process.
	defer func() {
		settleStops(ctx, gw, log)
		flush()
	}()
	defer every(2*time.Second, flush)()
	stopAsking, err := a.askProvider(ctx, gw, keys, client, log)
	if err != nil {
		return err
	}
	defer stopAsking()
	servers, asked, err := upstreams(cfg)
	if err != nil {
		return err
	}
	gw.LookUpWith(lookup.New(asked, client))
	toolsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	internal := newID() + newID()
	toolsURL, _ := url.Parse("http://" + toolsLn.Addr().String() + "/mcp")
	servers[ToolServer] = httpgw.Server{Upstream: toolsURL, Internal: internal}
	tools := toolserver.New(a.j, a.rules, a.db.Proposals(), cfg.proposalTTL(), now, internal, version)
	pages, err := uiHandler(a, gw, cfg.UIListen)
	if err != nil {
		return err
	}
	front := httpgw.New(gw, httpgw.Config{Servers: servers, PublicURL: cfg.PublicURL, Issuer: issuer, Client: client, Now: now, Health: func(ctx context.Context) error {
		if err := a.rules.Err(); err != nil {
			return err
		}
		return a.db.Ping(ctx)
	},
		Version: func() string { return a.rules.Current().Version }})
	return run(ctx, log, a, []listener{{name: "gateway", addr: cfg.Listen, handler: front}, {name: "ui", addr: cfg.UIListen, handler: pages},
		{name: "tools", ln: toolsLn, handler: tools}}, ready)
}

// upstreams returns the configured servers, as the gateway forwards to them
// and as it looks objects up in them.
func upstreams(cfg *Config) (map[string]httpgw.Server, map[string]lookup.Server, error) {
	servers, asked := map[string]httpgw.Server{}, map[string]lookup.Server{}
	for _, s := range cfg.Servers {
		u, _ := url.Parse(s.Upstream)
		credential, err := s.authorization()
		if err != nil {
			return nil, nil, err
		}
		servers[s.Name] = httpgw.Server{Upstream: u, Observed: s.ObserveWithCredential, Scopes: s.Scopes, Credential: credential}
		asked[s.Name] = lookup.Server{URL: s.Upstream, Authorization: credential}
	}
	return servers, asked, nil
}

// settleStops waits for the records of the stops under way.
func settleStops(ctx context.Context, gw *gateway.Gateway, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if !gw.Settle(ctx) {
		log.Error("stop records were still under way at the end")
	}
}

// flushStops writes the stop records the journal did not take (F-14).
func flushStops(ctx context.Context, gw *gateway.Gateway, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := gw.Flush(ctx); err != nil {
		log.Error("stop records wait for the journal", "count", gw.Unwritten(), "err", err)
	}
}

const (
	refreshEvery = 2 * time.Second
	refreshTime  = 2 * time.Second
)

// refresh reads what other instances wrote. A database connection that
// hangs must not hold it up, for withdrawals would go unseen (W-3): it is
// given up, with all others, and a new one asked at once.
func refresh(ctx context.Context, log *slog.Logger, what string, db *pg.DB, fn func(context.Context) error) {
	var err error
	for range 2 {
		limited, cancel := context.WithTimeout(ctx, refreshTime)
		err = fn(limited)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			break
		}
		db.Reset()
	}
	if err != nil {
		log.Error(what+" refresh failed", "err", err)
	}
}

// every runs fn at each interval d until the returned function is called,
// which waits for a run under way.
func every(d time.Duration, fn func()) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(d)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				fn()
			case <-quit:
				return
			}
		}
	}()
	return func() { close(quit); <-done }
}

// uiHandler serves the pages. Without DOORWARD_UI_PASSWORD they are
// served only on a loopback address (spec/audit-ui.md).
func uiHandler(a *app, gw *gateway.Gateway, addr string) (http.Handler, error) {
	password, err := secret("DOORWARD_UI_PASSWORD")
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("ui_listen: %w", err)
	}
	if ip := net.ParseIP(host); password == "" && (ip == nil || !ip.IsLoopback()) && host != "localhost" {
		return nil, fmt.Errorf("ui_listen %s is not a loopback address: set DOORWARD_UI_PASSWORD", addr)
	}
	return webui.New(audit.New(a.j, a.cat, a.rules, a.db.Proposals(), gw.Running, now), password)
}

type listener struct {
	name, addr string
	ln         net.Listener
	handler    http.Handler
}

// run serves each handler on its address until ctx ends, and refreshes
// the rule set so patches accepted by another instance take effect.
// ready gets each listener's actual address by name.
func run(ctx context.Context, log *slog.Logger, a *app, listeners []listener, ready func(map[string]string)) error {
	errs := make(chan error, len(listeners))
	var servers []*http.Server
	addrs := map[string]string{}
	for _, l := range listeners {
		ln, err := l.ln, error(nil)
		if ln == nil {
			ln, err = net.Listen("tcp", l.addr)
		}
		if err != nil {
			for _, s := range servers {
				_ = s.Close()
			}
			return err
		}
		s := &http.Server{Handler: l.handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
		servers = append(servers, s)
		log.Info("listening", "name", l.name, "addr", ln.Addr().String())
		addrs[l.name] = ln.Addr().String()
		go func() { errs <- s.Serve(ln) }()
	}
	if ready != nil {
		ready(addrs)
	}
	// Both go on while the servers drain: a request that still runs can
	// lose its right.
	refreshing := context.WithoutCancel(ctx)
	defer every(refreshEvery, func() { refresh(refreshing, log, "rule set", a.db.Urgent(), a.rules.Refresh) })()
	defer every(refreshEvery, func() { refresh(refreshing, log, "catalog", a.db, a.cat.Refresh) })()
	for {
		select {
		case err := <-errs:
			if !errors.Is(err, http.ErrServerClosed) {
				return err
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
