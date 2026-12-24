// Package gateway decides one MCP request and records it before it is
// forwarded (spec/gateway.md). Forwarding itself is the HTTP adapter's.
package gateway

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/domain/canonical"
	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Rules gives the rule set in force, and the error of its last refresh.
type Rules interface {
	Current() *policy.State
	Err() error
}

// Verifier checks a bearer token against the configured issuer, with
// the server's resource URL as audience.
type Verifier interface {
	Verify(ctx context.Context, server, token string) (identity.Claims, error)
}

// ReasonRulesStale: enforce mode refused a call because the rule set could
// not be refreshed, so a patch may be missing (F-13).
const ReasonRulesStale = "rules_stale"

// ReasonResume: the agent asked for the rest of a stream (Last-Event-ID)
// after a request of its session was stopped.
const ReasonResume = "resume_after_stop"

const (
	appendDeadline = 2 * time.Second
	maxSessions    = 10000
)

type Gateway struct {
	j        *journal.Journal
	cat      *catalog.Catalog
	rules    Rules
	verifier Verifier
	provider Provider
	now      func() time.Time
	newID    func() string

	running running

	mu        sync.Mutex
	gapMu     sync.Mutex
	stopMu    sync.Mutex
	enforced  map[string]bool
	sessions  map[string]string
	order     []string
	gap       record.Gap
	unwritten []unwritten
}

// New builds a gateway. verifier may be nil: tokens are then read, not
// verified.
func New(j *journal.Journal, cat *catalog.Catalog, rules Rules, verifier Verifier, now func() time.Time, newID func() string) *Gateway {
	return &Gateway{j: j, cat: cat, rules: rules, verifier: verifier, now: now, newID: newID, sessions: map[string]string{},
		running: running{calls: map[string]*tracked{}, stopped: map[string]bool{}}}
}

// AlwaysEnforce puts servers in enforce mode whatever the rule set says,
// as for doorward's own tool server, which shows the whole journal.
func (g *Gateway) AlwaysEnforce(servers ...string) {
	g.enforced = map[string]bool{}
	for _, s := range servers {
		g.enforced[s] = true
	}
}

type Request struct {
	Server        string
	HTTPMethod    string
	Body          []byte
	TooLarge      bool
	Headers       message.Headers
	Authorization string
	UserAgent     string
	SessionID     string
	// Resume is set on a GET that names the last event it has.
	Resume bool
}

// Verdict says what the adapter does next.
type Verdict struct {
	Forward bool
	// InjectCredential replaces the agent's Authorization with the
	// server's configured credential (enforce mode only, I-10).
	InjectCredential bool
	Status           int
	Body             []byte
	Unauthenticated  bool
	Attempt          string
	Message          message.Message
	Seq              int64
	// Agent is the actor's agent, passed to doorward's own tool server.
	Agent string

	tracked tracked
}

// Decide reads, attributes, decides and records one request.
func (g *Gateway) Decide(ctx context.Context, r Request) Verdict {
	m := message.Read(r.HTTPMethod, r.Body, r.TooLarge, r.Headers)
	actor, claims, authErr := g.actor(ctx, r, m)
	unreachable := errors.Is(authErr, ErrProviderUnreachable)
	if unreachable {
		authErr = nil
	}
	seen, now := g.running.mark(), g.now()
	state := g.stateFor(r.Server, g.rules.Current())
	call := policy.Call{Agent: actor.Agent, Grade: actor.Grade, Server: r.Server, Op: m.Op, Readable: m.Readable,
		ArgsExact: m.ArgsRecord == nil || m.ArgsRecord.Withheld == ""}
	call.Tier, call.Object, call.HasObject, call.ObjectInvalid = g.tier(state, r.Server, m)
	var d policy.Decision
	if authErr != nil {
		d = policy.Decision{Effect: policy.Deny, Reason: record.ReasonUnauthenticated, Enforced: state.Mode(r.Server) == policy.Enforce}
		if errors.As(authErr, new(Withdrawn)) {
			d.Reason = record.ReasonTokenRevoked
		}
		m.ArgsRecord = nil
	} else {
		d = policy.Decide(call, state, now)
	}
	session := sessionKey(r, actor.Agent)
	if d.Enforced && d.Effect == policy.Allow && r.Resume && g.running.hadStop(session) {
		d = policy.Decision{Effect: policy.Deny, Reason: ReasonResume, Enforced: true}
	}
	stale := authErr == nil && d.Enforced && g.rules.Err() != nil
	unreachable = unreachable && d.Enforced
	switch {
	case stale:
		d = policy.Decision{Effect: policy.Deny, Reason: ReasonRulesStale, Enforced: true}
	case unreachable:
		d = policy.Decision{Effect: policy.Deny, Reason: ReasonUnreachable, Enforced: true}
	}
	forward := authErr == nil && (!d.Enforced || d.Effect == policy.Allow)
	rec := &record.Decision{
		Attempt: g.newID(), Server: r.Server, Method: m.Method, Op: m.Op, Object: call.Object, Tier: call.Tier,
		Readable: m.Readable, Unreadable: m.Unreadable, Actor: actor, Args: m.ArgsRecord, Rules: state.Version,
		Effect: d.Effect, Rule: d.Rule, Reason: d.Reason, Enforced: d.Enforced, Forwarded: forward, Watch: d.Watch,
	}
	v := Verdict{Attempt: rec.Attempt, Message: m, Agent: actor.Agent,
		tracked: tracked{call: call, attempt: rec.Attempt, started: now, allowed: d.Effect == policy.Allow, seen: seen, session: session, actor: actor,
			token: identity.FromHeader(r.Authorization), claims: claims}}
	if err := g.append(ctx, rec); err != nil {
		if d.Enforced {
			return Verdict{Status: 503, Body: []byte("doorward: journal unavailable\n"), Attempt: rec.Attempt, Message: m}
		}
		g.missed()
	} else {
		v.Seq, v.tracked.seq = rec.Seq, rec.Seq
	}
	switch {
	case authErr != nil:
		v.Status, v.Unauthenticated = 401, true
	case stale:
		v.Status, v.Body = 503, []byte("doorward: rule set could not be refreshed\n")
	case unreachable:
		v.Status, v.Body = 503, []byte("doorward: identity provider does not answer\n")
	case forward:
		v.Forward = true
		v.InjectCredential = d.Enforced
	default:
		v.Status, v.Body = message.Refusal(m, d.Reason, v.Seq)
	}
	return v
}

// sessionKey is where a stopped answer could be resumed: the session, or
// all of the agent's requests to the server when it names none.
func sessionKey(r Request, agent string) string {
	if r.SessionID != "" {
		return r.Server + "\x00" + r.SessionID
	}
	return r.Server + "\x00\x00" + agent
}

func (g *Gateway) tier(s *policy.State, server string, m message.Message) (tier, object string, has, invalid bool) {
	if !m.Readable {
		return domcat.Unconfirmed, "", false, false
	}
	if m.Protocol {
		return domcat.Protocol, "", false, false
	}
	tier, arg := domcat.TierOf(g.cat.Tool(server, m.Op), s.Confirmation(server, m.Op))
	if arg == "" || m.Args == nil {
		return tier, "", false, false
	}
	if !m.Args.IsObject() {
		return tier, "", false, true
	}
	for _, mem := range m.Args.Members() {
		if mem.Name != arg && canonical.FoldKey(mem.Name) == canonical.FoldKey(arg) {
			return tier, "", false, true
		}
	}
	switch v := m.Args.Get(arg); {
	case v == nil:
		return tier, "", false, false
	case !v.IsString():
		return tier, "", false, true
	default:
		return tier, v.Str(), true, false
	}
}

var errNoToken = errors.New("gateway: no bearer token")

func (g *Gateway) actor(ctx context.Context, r Request, m message.Message) (record.Actor, identity.Claims, error) {
	client := g.client(r, m)
	tok := identity.FromHeader(r.Authorization)
	if g.verifier != nil {
		if tok == "" {
			return record.Actor{Client: client, Grade: identity.GradeUnknown}, identity.Claims{}, errNoToken
		}
		c, err := g.verifier.Verify(ctx, r.Server, tok)
		if err == nil {
			err = g.standing(ctx, tok, c)
		}
		if err != nil && !errors.Is(err, ErrProviderUnreachable) {
			unverified, _ := identity.ReadUnverified(tok)
			return identity.Actor(unverified, identity.GradeAsserted, client), c, err
		}
		return identity.Actor(c, identity.GradeVerified, client), c, err
	}
	if c, ok := identity.ReadUnverified(tok); ok {
		return identity.Actor(c, identity.GradeAsserted, client), c, nil
	}
	return record.Actor{Client: client, Grade: identity.GradeUnknown}, identity.Claims{}, nil
}

func (g *Gateway) client(r Request, m message.Message) string {
	if m.ClientName != "" {
		return m.ClientName
	}
	g.mu.Lock()
	name, ok := g.sessions[r.SessionID]
	g.mu.Unlock()
	if ok && r.SessionID != "" {
		return name
	}
	product, _, _ := strings.Cut(r.UserAgent, " ")
	product, _, _ = strings.Cut(product, "/")
	return product
}

func (g *Gateway) append(ctx context.Context, r record.Record) error {
	ctx, cancel := context.WithTimeout(ctx, appendDeadline)
	defer cancel()
	if g.Missed() > 0 {
		if err := g.flushGap(ctx); err != nil {
			return err
		}
	}
	return g.j.Append(ctx, r)
}

// flushGap writes the pending gap once: gapMu keeps two appends from both
// writing it (I-5).
func (g *Gateway) flushGap(ctx context.Context) error {
	g.gapMu.Lock()
	defer g.gapMu.Unlock()
	g.mu.Lock()
	pending := g.gap
	g.mu.Unlock()
	if pending.Missed == 0 {
		return nil
	}
	if err := g.j.Append(ctx, &record.Gap{Missed: pending.Missed, From: pending.From, To: pending.To}); err != nil {
		return err
	}
	g.mu.Lock()
	g.gap.Missed -= pending.Missed
	g.gap.From = pending.To
	if g.gap.Missed == 0 {
		g.gap = record.Gap{}
	}
	g.mu.Unlock()
	return nil
}

func (g *Gateway) missed() {
	ts := record.Time(g.now())
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.gap.Missed == 0 {
		g.gap.From = ts
	}
	g.gap.Missed++
	g.gap.To = ts
}

// Outcome is what the adapter saw of the upstream's answer.
type Outcome struct {
	Status    string
	HTTP      int
	Elapsed   time.Duration
	SessionID string
	// ToolList is the JSON-RPC answer to a tools/list request, if read.
	ToolList []byte
}

// Done records the outcome of a forwarded request and what it taught
// about the server.
func (g *Gateway) Done(ctx context.Context, server string, v Verdict, o Outcome) {
	g.running.remove(v.Attempt)
	if v.Message.ClientName != "" && o.SessionID != "" {
		g.remember(o.SessionID, v.Message.ClientName)
	}
	ctx, cancel := context.WithTimeout(ctx, appendDeadline)
	defer cancel()
	if o.ToolList != nil {
		if tools, err := domcat.ToolsFromAnswer(o.ToolList); err == nil {
			if v.Message.NextPage {
				tools = domcat.Merge(g.cat.Tools(server), tools)
			}
			_ = g.cat.Saw(ctx, server, tools)
		}
	}
	rec := &record.Outcome{Attempt: v.Attempt, Status: o.Status, HTTP: o.HTTP, MS: o.Elapsed.Milliseconds()}
	if err := g.append(ctx, rec); err != nil {
		g.missed()
	}
}

func (g *Gateway) remember(session, client string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.sessions[session]; !ok {
		g.order = append(g.order, session)
	}
	g.sessions[session] = client
	for len(g.order) > maxSessions {
		delete(g.sessions, g.order[0])
		g.order = g.order[1:]
	}
}

// Missed returns how many calls are waiting to be recorded as a gap.
func (g *Gateway) Missed() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gap.Missed
}
