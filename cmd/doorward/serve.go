package main

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/vladmsnk/doorward/internal/adapter/cli"
	"github.com/vladmsnk/doorward/internal/adapter/journalpg"
	"github.com/vladmsnk/doorward/internal/adapter/mcpproxy"
	"github.com/vladmsnk/doorward/internal/adapter/webui"
	"github.com/vladmsnk/doorward/internal/app/audit"
	"github.com/vladmsnk/doorward/internal/app/observe"
)

const (
	shutdownGrace     = 10 * time.Second
	readHeaderTimeout = 10 * time.Second
)

func serve(config cli.ServeConfig) error {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	journal, err := journalpg.Open(ctx, config.DatabaseURL)
	if err != nil {
		return err
	}
	defer journal.Close()

	servers := []*http.Server{{
		Addr:    config.Listen,
		Handler: newHandler(config, journal, logger),
		// No write timeout: an answer may be a stream that stays open.
		ReadHeaderTimeout: readHeaderTimeout,
	}}
	if config.UIListen != "" {
		servers = append(servers, &http.Server{
			Addr: config.UIListen,
			Handler: webui.New(webui.Config{
				Audit:    audit.New(journal, time.Now),
				Password: config.UIPassword,
				Log:      logger,
			}),
			ReadHeaderTimeout: readHeaderTimeout,
		})
	}
	logger.Info("doorward is observing", "listen", config.Listen, "upstream", config.Upstream.Host, "server", config.Server, "audit", config.UIListen)
	return run(ctx, servers)
}

// run serves until ctx ends or one server fails, then stops them all.
func run(ctx context.Context, servers []*http.Server) error {
	failed := make(chan error, len(servers))
	for _, server := range servers {
		go func() { failed <- server.ListenAndServe() }()
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-failed:
	}
	grace, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	for _, server := range servers {
		_ = server.Shutdown(grace)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func newHandler(config cli.ServeConfig, journal observe.Journal, logger *slog.Logger) http.Handler {
	return mcpproxy.New(mcpproxy.Config{
		Upstream:     config.Upstream,
		MaxBodyBytes: config.MaxBodyBytes,
		Log:          logger,
		Recorder: &observe.Service{
			Server:    config.Server,
			Journal:   journal,
			Now:       time.Now,
			AttemptID: newAttemptID,
		},
	})
}

func newAttemptID() string {
	return "att_" + strings.ToLower(rand.Text())
}
