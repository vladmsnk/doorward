package main

import (
	"context"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/identity"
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
	// dead is cancelled when the connections of now fall silent.
	dead  context.Context
	still context.CancelFunc
}

func newGate(t *testing.T, to string) *gate {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := &gate{ln: ln, to: to}
	g.dead, g.still = context.WithCancel(context.Background())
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
			dead := g.dead
			g.mu.Unlock()
			go func() { _, _ = io.Copy(silent{out, dead}, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(silent{in, dead}, out); _ = in.Close() }()
		}
	}()
	return g
}

// silent swallows what is written once dead is done.
type silent struct {
	net.Conn
	dead context.Context
}

func (s silent) Write(b []byte) (int, error) {
	if s.dead.Err() != nil {
		return len(b), nil
	}
	return s.Conn.Write(b)
}

// freeze leaves the connections made so far open and carries nothing more
// over them, as after a failover. New ones work.
func (g *gate) freeze() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.still()
	g.dead, g.still = context.WithCancel(context.Background())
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

// TestDeadDatabaseConnections (W-1, F-13): a refresh that hangs must not
// hide a withdrawal accepted elsewhere, from running or from new calls.
func TestDeadDatabaseConnections(t *testing.T) {
	ci := newStepCI(t, 2*time.Second)
	e := startOn(t, newIDP(t), ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	gated, gate := e.through()
	token := e.token("deploy-bot", "ci", time.Hour)
	c := gated.long(token)
	gate.freeze()
	time.Sleep(2200 * time.Millisecond) // a refresh has met a dead connection
	_, at := e.acceptHere(patchJSON("narrow", denyBuild))
	e.mustStop(ci, c, at, 5*time.Second)
	gated.call("deploy-bot", nextBuild)
	if d := e.decisions(); d[len(d)-1].Effect != "deny" {
		t.Fatalf("a new call after the deny: %+v", d[len(d)-1])
	}
	if h := gated.health(); !strings.HasPrefix(h, "ok") {
		t.Fatalf("healthz: %q", h)
	}
	e.checkJournal()
	gate.close(true) // or pgx waits 15 s for the dead connections
}

// TestAWithdrawalWhileAnInstanceEnds: SIGTERM leaves running requests ten
// seconds, in which they can lose their right.
func TestAWithdrawalWhileAnInstanceEnds(t *testing.T) {
	ci := newStepCI(t, 2*time.Second)
	e := startOn(t, newIDP(t), ci.srv)
	other := e.launch()
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	c := e.long(e.token("deploy-bot", "ci", time.Hour))
	e.cancel()
	_, at := other.acceptHere(patchJSON("narrow", denyBuild))
	other.mustStop(ci, c, at, 3*time.Second)
	other.checkJournal()
}

// TestA8EventStopsWithTheDatabaseGone: the provider ends the account while
// the journal can be neither read nor written.
func TestA8EventStopsWithTheDatabaseGone(t *testing.T) {
	ci := newStepCI(t, time.Second)
	idp := newEventIDP(t)
	e := startOn(t, idp, ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	e.cancel() // only the instance behind the gate asks the provider
	gated, gate := e.through()
	c := gated.long(e.token("deploy-bot", "ci", time.Hour))
	gate.close(true)
	at := time.Now()
	idp.send("evt-1", idp, nil, identity.AccountDisabled, idp.anna())
	end := <-ci.ended
	if d := end.at.Sub(at); end.finished || d > 5*time.Second {
		t.Fatalf("not stopped within 5 s without a database: finished %v, %v", end.finished, d)
	}
	if text := c.wait(t); !strings.Contains(text, "stopped (revoked), record pending, attempt ") {
		t.Fatalf("%q", text)
	}
	gate.close(false)
	eventually(t, 15*time.Second, "the records are written", func() bool { return len(e.stops()) == 1 })
	e.checkJournal()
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
