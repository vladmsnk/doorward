package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/adapter/llm"
	"github.com/vladmsnk/doorward/internal/adapter/manifest"
	"github.com/vladmsnk/doorward/internal/adapter/mcpclient"
	"github.com/vladmsnk/doorward/internal/app/adapt"
	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
	"github.com/vladmsnk/doorward/internal/domain/sqltext"
)

type adaptAsked struct {
	server, policy, profile, dir string
	since                        time.Duration
	look, refused                bool
}

const draftTimeout = 10 * time.Minute

func textReaders() map[string]domcat.TextReader {
	return map[string]domcat.TextReader{domcat.TextSQL: sqltext.Read, domcat.TextKubernetes: manifest.Read}
}

// adaptTo writes a profile, two unsigned patches and what the person who
// signs should look at. It changes nothing in the gateway.
func adaptTo(ctx context.Context, cfg *Config, asked adaptAsked, out io.Writer) error {
	i := slices.IndexFunc(cfg.Servers, func(s ServerConfig) bool { return s.Name == asked.server })
	switch {
	case cfg.Adapt == nil:
		return errors.New("adapt: the configuration names no model")
	case i < 0:
		return fmt.Errorf("server %q is not configured", asked.server)
	case asked.policy == "":
		return errors.New("adapt needs --policy")
	}
	in := adapt.Input{Name: asked.server}
	text, err := os.ReadFile(asked.policy)
	if err != nil {
		return err
	}
	in.Policy = string(text)
	if asked.profile != "" {
		raw, err := os.ReadFile(asked.profile)
		if err != nil {
			return err
		}
		if in.Known, err = domcat.ParseProfile(raw); err != nil {
			return err
		}
	}
	if asked.refused {
		if in.Refused, err = refusedCalls(ctx, cfg, asked.server, asked.since); err != nil {
			return err
		}
	}
	header, err := cfg.Servers[i].authorization()
	if err != nil {
		return err
	}
	key := ""
	if cfg.Adapt.KeyEnv != "" {
		if key, err = secretFor("adapt", cfg.Adapt.KeyEnv); err != nil {
			return err
		}
	}
	server := mcpclient.NewWith(cfg.Servers[i].Upstream, "doorward-adapt", header, &http.Client{Timeout: checkTimeout})
	if in.Tools, err = server.Describe(ctx); err != nil {
		return err
	}
	drafter := llm.NewDrafter(cfg.Adapt.URL, cfg.Adapt.Model, key, &http.Client{Timeout: draftTimeout})
	drafter.Effort = cfg.Adapt.ReasoningEffort
	agent := adapt.Agent{Model: drafter, Texts: textReaders(),
		Say: func(s string) { fmt.Fprintln(out, s) }}
	if asked.look {
		agent.Server = server
	}
	d, err := agent.Draft(ctx, in)
	if err != nil {
		if len(d.Profile.Operations) == 0 {
			return err
		}
		fmt.Fprintf(out, "There are no rules yet. The profile is worth keeping: give it with --profile next time\n")
		return errors.Join(err, writeProfile(asked.dir, d.Profile))
	}
	return writeDraft(asked, in, d, out)
}

// refusedCalls lists what agents asked for and no rule allowed. Calls
// without a verified agent are left out: anyone can make those.
func refusedCalls(ctx context.Context, cfg *Config, server string, since time.Duration) ([]string, error) {
	a, err := open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer a.db.Close()
	recs, err := a.recent(ctx, since)
	if err != nil {
		return nil, err
	}
	seen := map[string]int{}
	for _, d := range recs {
		if d.Server == server && d.Reason == policy.ReasonNotAllowed && d.Actor.Grade == identity.GradeVerified {
			seen[fmt.Sprintf("%s for %s: %s on %q", d.Actor.Agent, d.Actor.Principal, d.Op, d.Object)]++
		}
	}
	var out []string
	for call, times := range seen {
		out = append(out, fmt.Sprintf("%d times %s", times, call))
	}
	slices.Sort(out)
	return out[:min(len(out), maxRefused)], nil
}

const maxRefused = 200

func writeProfile(dir string, p domcat.Profile) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "profile.json"), append(b, '\n'), 0o600)
}

func writeDraft(asked adaptAsked, in adapt.Input, d adapt.Draft, out io.Writer) error {
	if err := writeProfile(asked.dir, d.Profile); err != nil {
		return err
	}
	tools := make([]record.Tool, 0, len(in.Tools))
	for _, t := range in.Tools {
		tools = append(tools, t.Tool)
	}
	confirmed := patch.Patch{Type: patch.Type, Class: patch.Settings, Issued: now().Format(time.RFC3339),
		Note: "Drafted by a model; review before signing"}
	confirmed.Catalog, _ = domcat.Draft(asked.server, d.Profile, tools)
	closes := func(r policy.Rule) bool { return r.Effect == policy.Deny }
	denies := slices.DeleteFunc(slices.Clone(d.Rules), func(r policy.Rule) bool { return !closes(r) })
	grants := patch.Grant(slices.DeleteFunc(slices.Clone(d.Rules), closes), now(), time.Time{})
	grants.Note = "Drafted by a model from the written policy; review before signing"
	patches := map[string]patch.Patch{"catalog.json": confirmed, "rules.json": grants}
	if len(denies) > 0 {
		patches["deny.json"] = patch.Patch{Type: patch.Type, Class: patch.Narrow, Issued: grants.Issued, Rules: denies, Note: grants.Note}
	}
	files := map[string][]byte{"review.md": []byte(reviewText(d))}
	for name, p := range patches {
		var b strings.Builder
		if err := writePatch(&b, p); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		files[name] = []byte(b.String())
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(asked.dir, name), body, 0o600); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "Wrote %s: read review.md, then sign and submit the patches beside it\n", asked.dir)
	return nil
}

func reviewText(d adapt.Draft) string {
	var b strings.Builder
	section := func(title string, lines []string) {
		if len(lines) > 0 {
			fmt.Fprintf(&b, "\n## %s\n\n- %s\n", title, strings.Join(lines, "\n- "))
		}
	}
	fmt.Fprintf(&b, "# Before you sign\n\nA model drafted this. %d example calls, written from the policy alone, are decided as it says; %d are not.\n\nObjects: %s\n",
		d.Passed, len(d.Failed), d.Scheme)
	var failed, critical []string
	for _, f := range d.Failed {
		failed = append(failed, fmt.Sprintf("%s for %q: %s `%s` is a %s (%s), the case expects %s: %s", f.Agent, f.Person, f.Tool, f.Args, f.Decided, f.Reason, f.Expect, f.Why))
	}
	for _, r := range d.Rules {
		for _, op := range r.Ops {
			if d.Profile.Tier(op) == domcat.Critical && r.Effect == policy.Allow {
				critical = append(critical, fmt.Sprintf("%s may use %s on %s", r.Agent, op, strings.Join(r.Objects, ", ")))
			}
		}
	}
	section("Rules and policy may disagree", failed)
	section("Critical operations opened", critical)
	section("Questions the policy leaves open", d.Open)
	section("Doubts about how tools are read", d.Doubts)
	return b.String()
}
