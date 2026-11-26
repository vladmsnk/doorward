package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/adapter/llm"
	"github.com/vladmsnk/doorward/internal/adapter/mcpclient"
	"github.com/vladmsnk/doorward/internal/app/guardian"
	"github.com/vladmsnk/doorward/internal/domain/detect"
	"github.com/vladmsnk/doorward/internal/domain/patch"
)

type keySigner struct {
	kid  string
	priv ed25519.PrivateKey
}

func (k keySigner) Sign(payload []byte) string { return patch.Sign(payload, k.kid, k.priv) }

type guardianFlags struct {
	gateway, tokenEnv, tokenFile, key string
	every, ttl                        time.Duration
	once                              bool
}

// runGuardian proposes patches from what the gateway records, calling
// doorward's tool server through the gateway with its own token (R-11).
func runGuardian(ctx context.Context, f guardianFlags, out io.Writer, log *slog.Logger) error {
	if f.gateway == "" {
		return errors.New("guardian needs --gateway, the gateway's base URL")
	}
	token := func() (string, error) {
		switch {
		case f.tokenFile != "":
			b, err := os.ReadFile(f.tokenFile)
			return strings.TrimSpace(string(b)), err
		case f.tokenEnv != "":
			return os.Getenv(f.tokenEnv), nil
		}
		return "", nil
	}
	hc := &http.Client{Timeout: 30 * time.Second}
	client := mcpclient.New(strings.TrimRight(f.gateway, "/")+"/mcp/"+ToolServer, token, hc)
	var signer guardian.Signer
	if f.key != "" {
		kid, priv, err := loadKey(f.key)
		if err != nil {
			return err
		}
		signer = keySigner{kid, priv}
	}
	var explain guardian.Explainer
	if base := os.Getenv("DOORWARD_GUARDIAN_LLM_URL"); base != "" {
		explain = llm.New(base, os.Getenv("DOORWARD_GUARDIAN_LLM_MODEL"), os.Getenv("DOORWARD_GUARDIAN_LLM_API_KEY"), hc)
	}
	cfg := detect.Defaults()
	cfg.TTL = f.ttl
	g := guardian.New(mcpclient.Tools{C: client}, explain, signer, cfg, now)
	for {
		outcomes, err := g.Once(ctx)
		if err != nil {
			if f.once {
				return err
			}
			log.Error("guardian run failed", "err", err)
		}
		for _, o := range outcomes {
			fmt.Fprintf(out, "%s %s %s %s: %s %s %v\n", o.Finding.Kind, o.Finding.Agent, o.Finding.Server, o.Finding.Op,
				o.Result.Status, short(o.Result.Digest), o.Result.Problems)
		}
		if f.once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(f.every):
		}
	}
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
