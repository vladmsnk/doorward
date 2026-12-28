package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/adapter/mcpclient"
	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// list is a flag that may be given more than once: objects may hold commas.
type list []string

func (l *list) String() string     { return strings.Join(*l, " ") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

// catalogDraft drafts confirmations from a reviewed profile or, without
// one, from the hints of the server itself.
func catalogDraft(ctx context.Context, a *app, server, profilePath string, out, notes io.Writer) error {
	tools, err := a.toolsOf(ctx, server)
	if err != nil {
		return err
	}
	p := patch.Patch{Type: patch.Type, Class: patch.Settings, Issued: now().Format(time.RFC3339)}
	if profilePath == "" {
		p.Catalog = domcat.DraftFromHints(server, tools)
		p.Note = "Tiers suggested by the server's own hints; review each before signing"
		fmt.Fprintln(notes, "No profile: the tiers are what the server says of itself. Review each one, and add object_arg where a grant should name objects.")
		for _, c := range p.Catalog {
			fmt.Fprintf(notes, "%-8s %s\n", c.Tier, c.Op)
		}
		return writePatch(out, p)
	}
	raw, err := os.ReadFile(profilePath) //nolint:gosec // the operator names the file
	if err != nil {
		return err
	}
	prof, err := domcat.ParseProfile(raw)
	if err != nil {
		return err
	}
	var unknown []string
	p.Catalog, unknown = domcat.Draft(server, prof, tools)
	for _, u := range unknown {
		fmt.Fprintf(notes, "not in the profile, stays unconfirmed: %s\n", u)
	}
	p.Note = "Confirmations drafted from profile " + prof.Profile + "; review before signing"
	return writePatch(out, p)
}

// toolsOf returns the tools a server described last. A server no agent
// has listed yet is asked with doorward's credential, and its answer is
// recorded like one that passed through the gateway.
func (a *app) toolsOf(ctx context.Context, server string) ([]record.Tool, error) {
	if tools := a.cat.Tools(server); len(tools) > 0 {
		return tools, nil
	}
	i := slices.IndexFunc(a.cfg.Servers, func(s ServerConfig) bool { return s.Name == server })
	if i < 0 {
		return nil, fmt.Errorf("server %q is not configured", server)
	}
	header, err := a.cfg.Servers[i].authorization()
	if err != nil {
		return nil, err
	}
	tools, err := mcpclient.NewWith(a.cfg.Servers[i].Upstream, "doorward-catalog", header, &http.Client{Timeout: checkTimeout}).List(ctx)
	if err != nil {
		return nil, fmt.Errorf("ask server %s for its tools: %w", server, err)
	}
	if len(tools) == 0 {
		return nil, fmt.Errorf("server %s offers no tools", server)
	}
	return tools, a.cat.Saw(ctx, server, tools)
}

// authorization is the header doorward sends to the server, empty when no
// credential is configured.
func (s ServerConfig) authorization() (string, error) {
	if s.CredentialEnv == "" {
		return "", nil
	}
	value, err := secretFor("server "+s.Name, s.CredentialEnv)
	if err != nil {
		return "", err
	}
	return s.CredentialPrefix + value, nil
}

func (a *app) recent(ctx context.Context, since time.Duration) ([]record.Decision, error) {
	from := record.Time(now().Add(-since))
	var recs []record.Decision
	err := a.j.Scan(ctx, 0, []string{record.KindDecision}, func(line []byte) error {
		var d record.Decision
		if err := record.DecodeAs(line, &d); err != nil {
			return err
		}
		if d.TS >= from {
			recs = append(recs, d)
		}
		return nil
	})
	return recs, err
}

// tierIn gives an operation's tier and whether calls to it have an object.
func (a *app) tierIn(s *policy.State, server string) func(op string) (string, bool) {
	return func(op string) (string, bool) {
		t, arg := domcat.TierOf(a.cat.Tool(server, op), s.Confirmation(server, op))
		return t, arg != ""
	}
}

func grantDraft(a *app, agent, server string, ops, objects []string, ttl time.Duration, out, notes io.Writer) error {
	if agent == "" || server == "" || len(ops) == 0 {
		return errors.New("grant draft needs --agent, --server and --op")
	}
	if !slices.Contains(a.cfg.serverNames(), server) {
		return fmt.Errorf("server %q is not configured", server)
	}
	tier := a.tierIn(a.rules.Current(), server)
	for _, op := range ops {
		if op == policy.Any {
			fmt.Fprintln(notes, "* opens every operation confirmed as read or write, also one confirmed later")
			continue
		}
		t, hasObject := tier(op)
		switch {
		case server != ToolServer && a.cat.Tool(server, op) == nil:
			fmt.Fprintf(notes, "%s: %s has not described an operation of this name\n", op, server)
		case server != ToolServer && (t == domcat.Critical || t == domcat.Unconfirmed):
			fmt.Fprintf(notes, "%s is %s\n", op, t)
		}
		if len(objects) > 0 && !hasObject {
			fmt.Fprintf(notes, "%s has no confirmed object argument: with --object this grant matches no call to it\n", op)
		}
	}
	var expires time.Time
	if ttl > 0 {
		expires = now().Add(ttl)
	}
	return writePatch(out, patch.Grant(agent, server, ops, objects, now(), expires))
}

// enforceDraft drafts the switch to enforce mode and says beside it which
// recorded calls would be refused from then on.
func enforceDraft(ctx context.Context, a *app, server string, since time.Duration, out, notes io.Writer) error {
	if server == ToolServer || !slices.Contains(a.cfg.serverNames(), server) {
		return fmt.Errorf("server %q is not configured", server)
	}
	state := a.rules.Current()
	if state.Mode(server) == policy.Enforce {
		return fmt.Errorf("server %s is in enforce mode already", server)
	}
	recs, err := a.recent(ctx, since)
	if err != nil {
		return err
	}
	calls, refusals := patch.Refusals(state, server, recs, a.tierIn(state, server), now())
	switch {
	case calls == 0:
		fmt.Fprintf(notes, "No calls to %s recorded in the last %s: nobody can say what enforce mode would refuse.\n", server, since)
	case len(refusals) == 0:
		fmt.Fprintf(notes, "All %d calls to %s of the last %s would pass.\n", calls, server, since)
	default:
		refused := 0
		for _, r := range refusals {
			refused += r.Calls
		}
		fmt.Fprintf(notes, "%d of %d calls to %s of the last %s would be refused:\n", refused, calls, server, since)
		for _, r := range refusals {
			fmt.Fprintf(notes, "%6d  %q %s %q: %s, last %s\n", r.Calls, r.Agent, r.Op, r.Object, r.Reason, r.Last)
		}
	}
	return writePatch(out, patch.EnforceMode(server, now()))
}
