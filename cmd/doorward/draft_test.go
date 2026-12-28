package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/patch"
)

// drafted runs a draft command's function on the journal of e and returns
// the patch and the notes beside it.
func (e *e2e) drafted(f func(a *app, out, notes *bytes.Buffer) error) (string, string) {
	e.t.Helper()
	cfg, err := loadConfig(e.config)
	if err != nil {
		e.t.Fatal(err)
	}
	a, err := open(context.Background(), cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	defer a.db.Close()
	var out, notes bytes.Buffer
	if err := f(a, &out, &notes); err != nil {
		e.t.Fatal(err)
	}
	return out.String(), notes.String()
}

// TestDraftsLeadToEnforce goes from a server nobody has described to one
// that enforces, without a profile and without a patch written by hand.
func TestDraftsLeadToEnforce(t *testing.T) {
	ctx := context.Background()
	e := startWith(t, newIDP(t))
	enforce := func(a *app, out, notes *bytes.Buffer) error { return enforceDraft(ctx, a, "ci", time.Hour, out, notes) }

	if _, notes := e.drafted(enforce); !strings.Contains(notes, "No calls to ci recorded") {
		t.Fatal(notes)
	}
	body, notes := e.drafted(func(a *app, out, notes *bytes.Buffer) error { return catalogDraft(ctx, a, "ci", "", out, notes) })
	var p patch.Patch
	if err := json.Unmarshal([]byte(body), &p); err != nil || len(p.Catalog) != 4 || !strings.Contains(notes, "read     getJobs") {
		t.Fatalf("%v %s %s", err, body, notes)
	}
	if got := lastAuth.Load(); got != "Bearer upstream-secret" {
		t.Fatalf("the server was asked with %q", got)
	}
	e.signSubmit(body)

	const jobs = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"getJobs","arguments":{}}}`
	e.call("report-bot", jobs)
	e.call("report-bot", jobs)
	if _, notes = e.drafted(enforce); !strings.Contains(notes, "2 of 2 calls to ci") || !strings.Contains(notes, `2  "report-bot" getJobs "": not_allowed`) {
		t.Fatal(notes)
	}
	body, _ = e.drafted(func(a *app, out, notes *bytes.Buffer) error {
		return grantDraft(a, grantAsked{agent: "report-bot", server: "ci", ops: []string{"getJobs"}}, out, notes)
	})
	e.signSubmit(body)
	body, notes = e.drafted(enforce)
	if !strings.Contains(notes, "All 2 calls to ci") {
		t.Fatal(notes)
	}
	e.signSubmit(body)
	if _, got := e.call("report-bot", jobs); !strings.Contains(got, "done") {
		t.Fatal(got)
	}
	if _, got := e.call("other-bot", jobs); !strings.Contains(got, "not_allowed") {
		t.Fatal(got)
	}
}

func TestDraftsRefuseAndWarn(t *testing.T) {
	e := start(t)
	for _, args := range [][]string{
		{"grant", "draft", "--server", "ci", "--op", "getJobs"},
		{"grant", "draft", "--agent", "bot", "--server", "ci"},
		{"grant", "draft", "--agent", "bot", "--server", "crm", "--op", "x"},
		{"grant", "draft", "--agent", "bot", "--server", "ci", "--role", "reader", "--object", "x"},
		{"grant", "draft", "--agent", "bot", "--server", "ci", "--profile", "../../profiles/gitea.json", "--role", "reader"},
		{"grant", "draft", "--agent", "bot", "--server", "ci", "--profile", "../../profiles/gitea.json", "--role", "owner", "--object", "x"},
		{"grant", "draft", "--agent", "bot", "--server", "ci", "--profile", "../../profiles/gitea.json", "--role", "reader", "--object", "x", "--op", "y"},
		{"enforce", "draft", "--server", "crm"},
		{"enforce", "draft", "--server", "doorward"},
		{"catalog", "draft", "--server", "crm"},
	} {
		if out, err := runCmd(append(args, "--config", e.config)...); err == nil {
			t.Errorf("%v: accepted\n%s", args, out)
		}
	}
	role, err := runCmd("grant", "draft", "--agent", "bot", "--server", "ci", "--profile", "../../profiles/gitea.json", "--role", "contributor",
		"--object", "shop/web", "--person", "anna", "--person", "-", "--config", e.config)
	if err != nil || !strings.Contains(role, `"shop/web/main"`) || !strings.Contains(role, `"anna"`) || strings.Contains(role, "merge") {
		t.Errorf("%v\n%s", err, role)
	}
	_, notes := e.drafted(func(a *app, out, notes *bytes.Buffer) error {
		return grantDraft(a, grantAsked{agent: "bot", server: "ci", ops: []string{"*", "getJbos"}, objects: []string{"x"}, ttl: time.Hour}, out, notes)
	})
	for _, want := range []string{"* opens every operation", "getJbos: ci has not described", "matches no call to it"} {
		if !strings.Contains(notes, want) {
			t.Errorf("no %q in\n%s", want, notes)
		}
	}
}
