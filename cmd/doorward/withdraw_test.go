package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func (e *e2e) page(path string) string {
	e.t.Helper()
	resp, err := http.Get(e.ui + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func TestWithdrawDraftSignedStopsEverything(t *testing.T) {
	ci := newStepCI(t, 200*time.Millisecond)
	e := startOn(t, newIDP(t), ci.srv)
	e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
	c := e.long(e.token("deploy-bot", "ci", time.Hour))
	if p := e.page("/running"); !strings.Contains(p, "triggerBuild") || !strings.Contains(p, "run-tests") {
		t.Fatalf("the call is not listed as running: %s", p)
	}
	draft := e.cmd("", "patch", "withdraw", "--config", e.config, "--agent", "deploy-bot")
	if strings.Count(draft, `"effect": "deny"`) != 2 {
		t.Fatalf("not one rule for each server: %s", draft)
	}
	_, at := e.acceptHere(draft)
	stop := e.mustStop(ci, c, at, time.Second)
	if p := e.page("/running"); strings.Contains(p, "triggerBuild") || !strings.Contains(p, "Nothing is running") {
		t.Errorf("a stopped call is still listed: %s", p)
	}
	if _, b := e.call("deploy-bot", nextBuild); !strings.Contains(b, "denied_by_rule") {
		t.Errorf("a new call: %s", b)
	}
	if _, b := e.callOn("doorward", "deploy-bot", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"journal_recent","arguments":{}}}`); !strings.Contains(b, "denied_by_rule") {
		t.Errorf("a call to doorward's own tools: %s", b)
	}
	list := e.cmd("", "withdrawal", "--config", e.config)
	seq := strings.Fields(strings.Split(list, "\n")[1])[0]
	report := e.cmd("", "withdrawal", "--config", e.config, seq)
	t.Log(report)
	for _, want := range []string{"by anna", "Note: Withdraws all access of deploy-bot", "1 stopped, the last " + fmt.Sprint(stop["ms"]) + " ms after", "stopped after", "cancel sent", notShown} {
		if !strings.Contains(report, want) {
			t.Errorf("the report does not say %q", want)
		}
	}
	if p := e.page("/withdrawals/" + seq); !strings.Contains(p, "stopped after") || !strings.Contains(e.page("/withdrawals"), "/withdrawals/"+seq) {
		t.Errorf("page: %s", p)
	}
	if err := dispatch(context.Background(), []string{"withdrawal", "--config", e.config, "1"}, nil, io.Discard, nil); err == nil {
		t.Error("a record that withdrew nothing got a report")
	}
	e.checkJournal()
}

func TestPlainKeepsTheTerminal(t *testing.T) {
	if got := plain("a\x1b[2Jb\nc\td\u202e"); strings.ContainsAny(got, "\x1b\n\t\u202e") || !strings.HasPrefix(got, "a") {
		t.Fatalf("%q", got)
	}
}

func TestWithdrawDraftSaysWhatWouldSurprise(t *testing.T) {
	e := start(t)
	e.call("deploy-bot", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	cfg, err := loadConfig(e.config)
	if err != nil {
		t.Fatal(err)
	}
	a, err := open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.db.Close()
	for _, x := range []struct {
		name, agent, server string
		fails               bool
		says, not           string
	}{
		{"no agent", "", "", true, "", ""},
		{"unknown server", "deploy-bot", "crm", true, "", ""},
		{"a misspelt agent", "deploy-bto", "", false, `no call by an agent named "deploy-bto"`, ""},
		{"a known agent", "deploy-bot", "", false, "ci is in observe mode", "no call by"},
		{"doorward's own tools always enforce", "deploy-bot", "doorward", false, "covers doorward;", "observe mode"},
	} {
		var out, notes bytes.Buffer
		err := withdrawDraft(context.Background(), a, x.agent, x.server, &out, &notes)
		if (err != nil) != x.fails || (err != nil && out.Len() > 0) {
			t.Errorf("%s: %v, printed %q", x.name, err, out.String())
		}
		if !strings.Contains(notes.String(), x.says) || (x.not != "" && strings.Contains(notes.String(), x.not)) {
			t.Errorf("%s: %q", x.name, notes.String())
		}
	}
}
