package jwks

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/identity"
)

func TestVerifyFetchesCachesAndSurvivesOutage(t *testing.T) {
	_, k1, _ := ed25519.GenerateKey(rand.Reader)
	_, k2, _ := ed25519.GenerateKey(rand.Reader)
	var fetches atomic.Int32
	var up atomic.Bool
	up.Store(true)
	var withSecond atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		if !up.Load() {
			http.Error(w, "down", 500)
			return
		}
		j1, _ := identity.PublicJWK("k1", "EdDSA", k1.Public())
		keys := []map[string]string{j1}
		if withSecond.Load() {
			j2, _ := identity.PublicJWK("k2", "EdDSA", k2.Public())
			keys = append(keys, j2)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	defer srv.Close()
	clock := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	v := New("https://idp", srv.URL, func(s string) string { return "https://gw/mcp/" + s }, srv.Client(), now)
	tok := func(k ed25519.PrivateKey, kid, aud string) string {
		s, _ := identity.Sign(map[string]any{"iss": "https://idp", "aud": aud, "client_id": "deploy-bot", "exp": clock.Add(time.Hour).Unix()}, "EdDSA", kid, k)
		return s
	}
	ctx := context.Background()
	if _, err := v.Verify(ctx, "jenkins", tok(k1, "k1", "https://gw/mcp/jenkins")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(ctx, "crm", tok(k1, "k1", "https://gw/mcp/jenkins")); !errors.Is(err, identity.ErrAudience) {
		t.Fatalf("a token for jenkins worked for crm: %v", err)
	}
	if _, err := v.Verify(ctx, "jenkins", tok(k1, "k1", "https://gw/mcp/jenkins")); err != nil || fetches.Load() != 1 {
		t.Fatalf("not cached: %d %v", fetches.Load(), err)
	}
	withSecond.Store(true)
	clock = clock.Add(time.Minute)
	if _, err := v.Verify(ctx, "jenkins", tok(k2, "k2", "https://gw/mcp/jenkins")); err != nil {
		t.Fatalf("new key not fetched: %v", err)
	}
	up.Store(false)
	clock = clock.Add(10 * time.Minute)
	if _, err := v.Verify(ctx, "jenkins", tok(k1, "k1", "https://gw/mcp/jenkins")); err != nil {
		t.Fatalf("cached key must serve while the provider is down: %v", err)
	}
}

func TestCallersDuringAFetchWaitForIt(t *testing.T) {
	_, k1, _ := ed25519.GenerateKey(rand.Reader)
	release := make(chan struct{})
	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		<-release
		j1, _ := identity.PublicJWK("k1", "EdDSA", k1.Public())
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{j1}})
	}))
	defer srv.Close()
	clock := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	v := New("https://idp", srv.URL, func(s string) string { return "https://gw/mcp/" + s }, srv.Client(), func() time.Time { return clock })
	tok, _ := identity.Sign(map[string]any{"iss": "https://idp", "aud": "https://gw/mcp/jenkins", "client_id": "deploy-bot", "exp": clock.Add(time.Hour).Unix()}, "EdDSA", "k1", k1)

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.Verify(cancelled, "jenkins", tok); err == nil {
		t.Fatal("verified without keys")
	}
	errs := make(chan error, 8)
	for range 8 {
		go func() {
			_, err := v.Verify(context.Background(), "jenkins", tok)
			errs <- err
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	for range 8 {
		if err := <-errs; err != nil {
			t.Fatalf("a caller arriving during the fetch got no keys: %v", err)
		}
	}
	if n := fetches.Load(); n != 1 {
		t.Fatalf("a cancelled first caller must not cost the fetch: %d fetches", n)
	}
}
