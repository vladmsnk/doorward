// Package gateway decides one MCP request and records it, before it is
// forwarded or after it is refused (spec/gateway.md). Forwarding itself is the HTTP adapter's.
package gateway

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/vladmsnk/doorward/internal/app/catalog"
	"github.com/vladmsnk/doorward/internal/app/journal"
	"github.com/vladmsnk/doorward/internal/app/lookup"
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

const (
	appendDeadline = 2 * time.Second
	maxSessions    = 10000
)

type Gateway struct {
	j        *journal.Journal
	stops    *journal.Journal
	cat      *catalog.Catalog
	rules    Rules
	verifier Verifier
	provider Provider
	now      func() time.Time
	newID    func() string
	review   *Review
	earlier  history
	texts    map[string]domcat.TextReader
	asker    lookup.Asker
	// names says which claims name the agent and the person of a token.
	names identity.Names

	running  running
	refusals refusals
	// stopping counts the stops whose record is not written or kept yet.
	stopping sync.WaitGroup

	mu        sync.Mutex
	gapMu     sync.Mutex
	stopMu    sync.Mutex
	known     *onceWritten         // under stopMu
	asked     map[string]time.Time // by token, used by CheckTokens alone
	enforced  map[string]bool
	sessions  map[string]string
	order     []string
	gap       record.Gap
	unwritten []unwritten
}

// New builds a gateway. verifier may be nil: tokens are then read, not
// verified.
func New(j *journal.Journal, cat *catalog.Catalog, rules Rules, verifier Verifier, now func() time.Time, newID func() string) *Gateway {
	return &Gateway{j: j, stops: j, cat: cat, rules: rules, verifier: verifier, now: now, newID: newID, sessions: map[string]string{}, asked: map[string]time.Time{},
		running: running{calls: map[string]*tracked{}, ids: map[requestID]*tracked{}, waiting: map[string]held{}}}
}

// RecordStopsIn sets the journal, the same one, for stops and signals: it
// must not wait behind the records of calls (W-3).
func (g *Gateway) RecordStopsIn(j *journal.Journal) { g.stops = j }

// NameBy sets the claims that name the agent and the person of a token;
// the agent's is the one the verifier requires.
func (g *Gateway) NameBy(names identity.Names) { g.names = names }

// ReadTexts sets the readers of texts that hold what a call acts on, by
// the name a confirmation gives them.
func (g *Gateway) ReadTexts(readers map[string]domcat.TextReader) { g.texts = readers }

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
	// Task is what the agent's program says it was asked to do.
	Task string
	// Resume is set on a GET that names the last event it has, LastEvent.
	Resume    bool
	LastEvent string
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
	// Events takes the ids of the events the agent is given. Rest are the
	// requests whose answer this one may carry on; RestSure when it does.
	Events   *EventIDs
	Rest     []Connection
	RestSure bool

	tracked *tracked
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
	call := policy.Call{Agent: actor.Agent, Grade: actor.Grade, Person: actor.Principal, Server: r.Server, Readable: m.Readable,
		ArgsExact: m.ArgsRecord == nil || m.ArgsRecord.Withheld == ""}
	call.Target, call.Also, call.Invalid = g.read(ctx, state, r.Server, m, authErr == nil)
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
	t := &tracked{call: call, attempt: g.newID(), started: now, seen: seen, place: placeOf(r.Server, r.SessionID, identityOf(actor)), actor: actor,
		token: identity.FromHeader(r.Authorization), claims: claims, answers: answers(m), events: &EventIDs{}}
	t.id = requestID{r.Server, t.place.session, keyOf(string(m.ID))}
	var sure bool
	if r.Resume && d.Effect == policy.Allow {
		var stopped bool
		if t.rest, sure, stopped = g.running.restOf(t.place, r.LastEvent, now); stopped && d.Enforced {
			d = policy.Decision{Effect: policy.Deny, Reason: record.ReasonResume, Enforced: true}
		} else if d.Enforced && g.checksAnswers(state, r.Server) {
			d = policy.Decision{Effect: policy.Deny, Reason: record.ReasonAnswerUnchecked, Enforced: true}
		}
	}
	if d.Enforced && d.Effect == policy.Allow {
		if t.owner = identityOf(actor); !m.Protocol && g.running.full(t.owner, now) {
			d = policy.Decision{Effect: policy.Deny, Reason: record.ReasonUnanswered, Enforced: true}
		}
	}
	stale := authErr == nil && d.Enforced && g.rules.Err() != nil
	unreachable = unreachable && d.Enforced
	switch {
	case stale:
		d = policy.Decision{Effect: policy.Deny, Reason: record.ReasonRulesStale, Enforced: true}
	case unreachable:
		d = policy.Decision{Effect: policy.Deny, Reason: record.ReasonUnreachable, Enforced: true}
	}
	d, check := g.ask(ctx, d, call, m, state, r.Task)
	if d.Enforced && d.Effect == policy.Allow && !g.running.claim(t) {
		d = policy.Decision{Effect: policy.Deny, Reason: record.ReasonIDInUse, Enforced: true}
	}
	t.allowed = d.Effect == policy.Allow
	t.described = g.described(state, call)
	forward := authErr == nil && (!d.Enforced || d.Effect == policy.Allow)
	rec := &record.Decision{
		Attempt: t.attempt, Server: r.Server, Method: m.Method, Op: call.Op, Object: call.Object, Tier: call.Tier,
		Readable: m.Readable, Unreadable: m.Unreadable, Actor: actor, Args: m.ArgsRecord, Rules: state.Version,
		Effect: d.Effect, Rule: d.Rule, Reason: d.Reason, Enforced: d.Enforced, Forwarded: forward, Watch: d.Watch,
	}
	if rec.Check = check; len(call.Also) > 0 {
		rec.Targets = targetsOf(call)
	}
	if g.review != nil && !m.Protocol && m.Readable {
		key := historyKey(call, clip(r.Task, maxTask))
		g.earlier.add(key, now, g.review.remembered(call, m, t.attempt, d.Effect))
		if g.review.Answers {
			t.history = key
		}
	}
	v := Verdict{Attempt: rec.Attempt, Message: m, Agent: actor.Agent, Events: t.events, RestSure: sure, tracked: t}
	for _, o := range t.rest {
		v.Rest = append(v.Rest, o.conn)
	}
	if forward || !g.recordLater(ctx, rec, now, len(r.Body)) {
		if err := g.append(ctx, g.j, rec); err != nil {
			if d.Enforced {
				g.running.remove(t)
				return Verdict{Status: 503, Body: []byte("doorward: journal unavailable\n"), Attempt: rec.Attempt, Message: m}
			}
			g.missed()
		} else {
			v.Seq, t.seq = rec.Seq, rec.Seq
		}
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
		v.Status, v.Body = message.Refusal(m, d.Reason, v.Attempt, v.Seq)
	}
	return v
}

// read lists what a call does, as its confirmation says how to read it.
// Unconfirmed operations are known by their name alone.
func (g *Gateway) read(ctx context.Context, s *policy.State, server string, m message.Message, known bool) (target domcat.Target, also []domcat.Target, invalid string) {
	target = domcat.Target{Op: m.Op, Tool: m.Op, Tier: domcat.Unconfirmed}
	if !m.Readable {
		return target, nil, ""
	}
	if m.Protocol {
		target.Tier = domcat.Protocol
		return target, nil, ""
	}
	c := domcat.InForce(g.cat.Tool(server, m.Op), s.Confirmation(server, m.Op))
	if c == nil {
		return target, nil, ""
	}
	target.Tier = c.Tier
	targets, invalid := c.Read(m.Args, domcat.Sources{Texts: g.texts, Find: g.finder(ctx, s, server, known)})
	if invalid != "" {
		return target, nil, invalid
	}
	return targets[0], targets[1:], ""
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
			return g.names.Actor(unverified, identity.GradeAsserted, client), c, err
		}
		return g.names.Actor(c, identity.GradeVerified, client), c, err
	}
	if c, ok := identity.ReadUnverified(tok); ok {
		return g.names.Actor(c, identity.GradeAsserted, client), c, nil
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

func (g *Gateway) append(ctx context.Context, j *journal.Journal, r record.Record) error {
	ctx, cancel := context.WithTimeout(ctx, appendDeadline)
	defer cancel()
	if g.Missed() > 0 {
		if err := g.flushGap(ctx, j); err != nil {
			return err
		}
	}
	return j.Append(ctx, r)
}

// flushGap writes the pending gap once: gapMu keeps two appends from both
// writing it (I-5).
func (g *Gateway) flushGap(ctx context.Context, j *journal.Journal) error {
	g.gapMu.Lock()
	defer g.gapMu.Unlock()
	g.mu.Lock()
	pending := g.gap
	g.mu.Unlock()
	if pending.Missed == 0 {
		return nil
	}
	if err := j.Append(ctx, &record.Gap{Missed: pending.Missed, From: pending.From, To: pending.To}); err != nil {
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
	// Answer is what the check of the answer found, nil without one.
	Answer *record.Answer
	// Held is not 0 when the connection ended without the answer and the
	// tool server may work on: the bytes the adapter keeps to cancel it.
	Held int64
}

// Done records the outcome of a forwarded request and what it taught
// about the server.
func (g *Gateway) Done(ctx context.Context, server string, v Verdict, o Outcome) {
	g.running.done(v.tracked, o.Held, g.now())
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
	rec := &record.Outcome{Attempt: v.Attempt, Status: o.Status, HTTP: o.HTTP, MS: o.Elapsed.Milliseconds(), Answer: o.Answer}
	if err := g.append(ctx, g.j, rec); err != nil {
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
