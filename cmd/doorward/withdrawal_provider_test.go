package main

import (
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newAskedIDP(t *testing.T) *testIDP {
	idp := newIDP(t)
	idp.introspection = true
	return idp
}

const nextBuild = `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"triggerBuild","arguments":{"jobFullName":"run-tests"}}}`

func TestA10RevokedTokenStopsTheCall(t *testing.T) {
	ci := newStepCI(t, time.Second)
	idp := newAskedIDP(t)
	e := startOn(t, idp, ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	token := e.token("deploy-bot", "ci", time.Hour)
	c := e.long(token)
	at := time.Now()
	idp.revoked.Store("deploy-bot", true)
	rec := e.mustStopFor(ci, c, at, 5*time.Second, "revoked")
	if rec["cause"] != "token" || rec["reason"] != "token_revoked" || rec["source"] != "" {
		t.Fatalf("%v", rec)
	}
	if code, www := e.raw("Bearer "+token, nextBuild); code != 401 || !strings.Contains(www, `error="invalid_token"`) {
		t.Fatalf("a new call with the revoked token: %d %q", code, www)
	}
	if d := e.decisions(); d[len(d)-1].Reason != "token_revoked" || d[len(d)-1].Forwarded {
		t.Fatalf("%+v", d[len(d)-1])
	}
	e.checkJournal()
}

// TestA5ExpiryIsNoWithdrawalForTheProviderEither: the provider answers
// "not active" as soon as the token expires, during the call.
func TestA5ExpiryIsNoWithdrawalForTheProviderEither(t *testing.T) {
	ci := newStepCI(t, time.Second)
	e := startOn(t, newAskedIDP(t), ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	c := e.long(e.token("deploy-bot", "ci", 7*time.Second))
	e.mustFinish(ci, c)
	if n := len(e.stops()); n != 0 {
		t.Fatalf("%d stop records", n)
	}
}

func TestProviderDownLetsRunningCallsFinish(t *testing.T) {
	ci := newStepCI(t, 300*time.Millisecond)
	idp := newAskedIDP(t)
	e := startOn(t, idp, ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	token := e.token("deploy-bot", "ci", time.Hour)
	c := e.long(token)
	idp.down.Store(true)
	e.mustFinish(ci, c)
	time.Sleep(2 * time.Second)
	if code, _ := e.raw("Bearer "+token, nextBuild); code != 200 {
		t.Fatalf("the last answer counts for 30 s: %d", code)
	}
	fresh := e.idp.token("support-bot", "http://doorward.test/mcp/ci", time.Hour)
	if code, _ := e.raw("Bearer "+fresh, nextBuild); code != 503 {
		t.Fatalf("a token nobody can answer for, in enforce mode: %d", code)
	}
	if d := e.decisions(); d[len(d)-1].Reason != "provider_unreachable" {
		t.Fatalf("%+v", d[len(d)-1])
	}
}

// TestFailingTokenChecksAreLogged: with nothing running, a call that was
// refused is the only sign of a wrong address or secret.
func TestFailingTokenChecksAreLogged(t *testing.T) {
	idp := newAskedIDP(t)
	e := startOn(t, idp, fakeCI(t))
	idp.down.Store(true)
	e.call("deploy-bot", nextBuild)
	eventually(t, 5*time.Second, "a line in the log", func() bool { return strings.Contains(e.log.String(), "token checks fail") })
	idp.down.Store(false)
	e.call("support-bot", nextBuild)
	eventually(t, 5*time.Second, "its end in the log", func() bool { return strings.Contains(e.log.String(), "token checks: work again") })
}

// gate is a way to the database that a test can close.
type gate struct {
	ln    net.Listener
	to    string
	mu    sync.Mutex
	shut  bool
	conns []net.Conn
}

func newGate(t *testing.T, to string) *gate {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := &gate{ln: ln, to: to}
	t.Cleanup(func() { _ = ln.Close(); g.close(true) })
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", g.to)
			g.mu.Lock()
			if err != nil || g.shut {
				_ = in.Close()
				if out != nil {
					_ = out.Close()
				}
				g.mu.Unlock()
				continue
			}
			g.conns = append(g.conns, in, out)
			g.mu.Unlock()
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
	}()
	return g
}

func (g *gate) close(shut bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.shut = shut
	if shut {
		for _, c := range g.conns {
			_ = c.Close()
		}
		g.conns = nil
	}
}

// through runs another instance that reaches the database through a gate.
func (e *e2e) through() (*e2e, *gate) {
	e.t.Helper()
	u, err := url.Parse(e.dsn)
	if err != nil {
		e.t.Fatal(err)
	}
	g := newGate(e.t, u.Host)
	u.Host = g.ln.Addr().String()
	e.t.Setenv("E2E_GATED_URL", u.String())
	raw, _ := os.ReadFile(e.config)
	path := filepath.Join(e.dir, "gated.json")
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), "E2E_DATABASE_URL", "E2E_GATED_URL", 1)), 0o600); err != nil { //nolint:gosec // our own temporary directory
		e.t.Fatal(err)
	}
	gated := &e2e{t: e.t, idp: e.idp, dir: e.dir, config: path, dsn: e.dsn}
	return gated.launch(), g
}

// TestA8StoppedWithTheDatabaseGone: nothing can be written when the token
// is revoked; the call stops all the same, and the record follows.
func TestA8StoppedWithTheDatabaseGone(t *testing.T) {
	ci := newStepCI(t, time.Second)
	idp := newAskedIDP(t)
	e := startOn(t, idp, ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	gated, gate := e.through()
	c := gated.long(e.token("deploy-bot", "ci", time.Hour))
	gate.close(true)
	at := time.Now()
	idp.revoked.Store("deploy-bot", true)
	end := <-ci.ended
	if d := end.at.Sub(at); end.finished || d > 5*time.Second {
		t.Fatalf("not stopped within 5 s without a database: finished %v, %v", end.finished, d)
	}
	if text := c.wait(t); !strings.Contains(text, "stopped (revoked), record pending, attempt ") {
		t.Fatalf("%q", text)
	}
	if len(e.stops()) != 0 {
		t.Fatal("a record with the database gone")
	}
	gate.close(false)
	eventually(t, 15*time.Second, "the record is written", func() bool { return len(e.stops()) == 1 })
	eventually(t, 5*time.Second, "healthz is well again", func() bool { return strings.HasPrefix(gated.health(), "ok") })
	e.checkJournal()
}
