package main

import (
	"context"
	"io"
	"log/slog"
	"testing"
)

func TestServeRefusesAServerWithoutItsCredential(t *testing.T) {
	e := start(t)
	cfg, err := loadConfig(e.config)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Servers[0].CredentialEnv = "SERVE_UNSET"
	// The context ends the run if serve starts after all.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := func(map[string]string) {
		t.Error("it listens")
		cancel()
	}
	err = serve(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), ready)
	if want := "server ci: neither SERVE_UNSET nor SERVE_UNSET_FILE is set"; err == nil || err.Error() != want {
		t.Fatalf("%v, want %q", err, want)
	}
}
