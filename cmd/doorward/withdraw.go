package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/vladmsnk/doorward/internal/domain/patch"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// withdrawDraft prints one patch that takes an agent's access away on
// every configured server, or on one. What would surprise its signer goes
// to notes.
func withdrawDraft(ctx context.Context, a *app, agent, server string, out, notes io.Writer) error {
	if agent == "" {
		return errors.New("patch withdraw: --agent is required")
	}
	servers := a.cfg.serverNames()
	if server != "" {
		if !slices.Contains(servers, server) {
			return fmt.Errorf("server %q is not configured", server)
		}
		servers = []string{server}
	}
	seen := agent == policy.Any
	err := a.j.Scan(ctx, 0, []string{record.KindDecision}, func(line []byte) error {
		if seen {
			return nil
		}
		var d record.Decision
		if err := record.DecodeAs(line, &d); err != nil {
			return err
		}
		seen = d.Actor.Agent == agent
		return nil
	})
	if err != nil {
		return err
	}
	if !seen {
		fmt.Fprintf(notes, "no call by an agent named %q is recorded: check the name on the Overview page\n", agent)
	}
	state := a.rules.Current()
	for _, s := range servers {
		if s != ToolServer && state.Mode(s) != policy.Enforce {
			fmt.Fprintf(notes, "%s is in observe mode: calls there will be recorded as denied, and neither refused nor stopped\n", s)
		}
	}
	fmt.Fprintf(notes, "covers %s; a server configured later needs another patch\n", strings.Join(servers, ", "))
	return writePatch(out, patch.Withdraw(agent, servers, now()))
}
