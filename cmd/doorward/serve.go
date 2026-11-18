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
	"github.com/vladmsnk/doorward/internal/app/observe"
)

const shutdownGrace = 10 * time.Second

func serve(config cli.ServeConfig) error {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	journal, err := journalpg.Open(ctx, config.DatabaseURL)
	if err != nil {
		return err
	}
	defer journal.Close()

	server := &http.Server{
		Addr:    config.Listen,
		Handler: newHandler(config, journal, logger),
		// No write timeout: an answer may be a stream that stays open.
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		grace, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		_ = server.Shutdown(grace)
	}()

	logger.Info("doorward is observing", "listen", config.Listen, "upstream", config.Upstream.Host, "server", config.Server)
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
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
