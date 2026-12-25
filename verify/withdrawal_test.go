package main

import (
	"strings"
	"testing"
)

const withdrawals = "journal-withdrawal.jsonl"

func TestWithdrawalJournalVerifies(t *testing.T) {
	rep, err := run(golden(t, withdrawals))
	if err != nil || rep.Stops != 5 || !strings.HasSuffix(rep.String(), ", 5 stops") {
		t.Fatalf("%v %v", err, rep)
	}
	if err := runPinned(golden(t, withdrawals), pin(t, goldenKeys(t, golden(t, withdrawals)))); err != nil {
		t.Fatal(err)
	}
}

// TestJournalsFromBeforeStillVerify (A13): the same bytes, the same words.
func TestJournalsFromBeforeStillVerify(t *testing.T) {
	lines := golden(t, "journal-patches.jsonl")
	rep, err := run(lines)
	if err != nil || rep.String() != "ok: 9 records, 5 patches, 3 decisions" {
		t.Fatalf("%v %v", err, rep)
	}
	for _, l := range lines {
		if !strings.Contains(l, `"schema":1`) {
			t.Fatalf("not a schema 1 record: %s", l)
		}
	}
}

func lineWith(t *testing.T, lines []string, part string) int {
	t.Helper()
	for i, l := range lines {
		if strings.Contains(l, part) {
			return i
		}
	}
	t.Fatalf("no line with %s", part)
	return 0
}

// TestStopRecordCannotBeChangedOrRemoved (A13), first by hand, then by
// someone who also recomputes the chain.
func TestStopRecordCannotBeChangedOrRemoved(t *testing.T) {
	lines := golden(t, withdrawals)
	i := lineWith(t, lines, `"cancel":"sent"`)
	changed := append([]string(nil), lines...)
	changed[i] = strings.Replace(changed[i], `"cancel":"sent"`, `"cancel":"failed"`, 1)
	if _, err := run(changed); err == nil || !strings.Contains(err.Error(), "hash does not match") {
		t.Errorf("changed: %v", err)
	}
	if _, err := run(append(append([]string(nil), lines[:i]...), lines[i+1:]...)); err == nil || !strings.Contains(err.Error(), "seq") {
		t.Errorf("removed: %v", err)
	}
	cases := []struct {
		name, line, from, to, want string
	}{
		{"another attempt", `"cancel":"sent"`, `"attempt":"0000000000000001"`, `"attempt":"00000000000000ff"`, "without an earlier decision"},
		{"stopped twice", `"never_opened"`, `"attempt":"0000000000000002"`, `"attempt":"0000000000000001"`, "stopped twice"},
		{"another patch", `"cancel":"sent"`, `"source":"`, `"source":"f`, "not an earlier patch"},
		{"faster than it was", `"cancel":"sent"`, `"ms":8`, `"ms":1`, "not the time from withdrawn to at"},
		{"withdrawn later than it was", `"cancel":"sent"`, `"withdrawn":"2026-11-26T12:00:00.000Z"`, `"withdrawn":"2026-11-26T12:00:00.004Z"`, "ms"},
		{"claims the server stopped", `"cancel":"sent"`, `"cancel":"sent"`, `"cancel":"confirmed"`, "unknown cancel"},
		{"claims to have run on", `"cancel":"sent"`, `"connection":"closed"`, `"connection":"left_open"`, "action and connection"},
		{"cancel without a connection", `"never_opened"`, `"cancel":"not_needed"`, `"cancel":"sent"`, "never opened"},
		{"messages without an answer", `"never_opened"`, `"messages":0`, `"messages":4`, "messages and no answer"},
		{"an event never accepted", `"cause":"event"`, `"source":"evt-1"`, `"source":"evt-2"`, "not an earlier signal"},
		{"a token check with a source", `"cause":"token"`, `"source":""`, `"source":"x"`, "with a source"},
		{"a provider's stop with a patch's reason", `"cause":"event"`, `"reason":"token_revoked"`, `"reason":"not_allowed"`, "another reason"},
		{"a patch's stop with a provider's reason", `"cancel":"sent"`, `"reason":"denied_by_rule"`, `"reason":"token_revoked"`, "reason of a decision"},
		{"a patch's stop for being allowed", `"cancel":"sent"`, `"reason":"denied_by_rule"`, `"reason":"allowed"`, "reason of a decision"},
		{"a patch's stop for an outage", `"cancel":"sent"`, `"reason":"denied_by_rule"`, `"reason":"provider_unreachable"`, "reason of a decision"},
		{"a rule of no patch", `"cancel":"sent"`, `"rule":"cf8b4741ea7d/0"`, `"rule":"cf8b4741ea7e/0"`, "no earlier patch"},
		{"no rule", `"cancel":"sent"`, `"rule":"cf8b4741ea7d/0"`, `"rule":""`, "no earlier patch"},
		{"a rule that did not deny", `"cancel":"sent"`, `"reason":"denied_by_rule"`, `"reason":"not_allowed"`, "none denied"},
		{"messages that are no number", `"never_opened"`, `"messages":0`, `"messages":"many"`, "whole number"},
		{"half a millisecond", `"cancel":"sent"`, `"ms":8`, `"ms":8.5`, "whole number"},
		{"a stop as schema 1", `"cancel":"sent"`, `"schema":2`, `"schema":1`, "known kind"},
		{"a decision as schema 2", `"attempt":"0000000000000004"`, `"schema":1`, `"schema":2`, "known kind"},
		{"stopped although it was denied", `"attempt":"0000000000000002"`, `"effect":"allow"`, `"effect":"deny"`, "not allowed and forwarded"},
		{"a person without a time", `"jti":"evt-1"`, `"before":"2026-11-26T12:00:00.000Z"`, `"before":""`, "without a time"},
		{"a signal of another kind", `"jti":"evt-1"`, `session-revoked`, `session-approved`, "unknown event"},
	}
	for _, x := range cases {
		edited := append([]string(nil), lines...)
		at := lineWith(t, edited, x.line)
		after := strings.Replace(edited[at], x.from, x.to, 1)
		if after == edited[at] {
			t.Errorf("%s: the edit did not apply to %s", x.name, edited[at])
			continue
		}
		edited[at] = after
		_, err := run(reseal(t, edited, 0))
		if err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: got %v, want %q", x.name, err, x.want)
		}
	}
}

// TestStopOfAnAnsweredRequest: whichever record comes first, a request
// cannot have been stopped and have got its answer.
func TestStopOfAnAnsweredRequest(t *testing.T) {
	for _, before := range []bool{false, true} {
		for status, fine := range map[string]bool{"unknown": true, "ok": false, "error": false} {
			lines := golden(t, withdrawals)
			i := lineWith(t, lines, `"kind":"outcome"`)
			ended := strings.Replace(lines[i], `"unknown"`, `"`+status+`"`, 1)
			if before {
				i = lineWith(t, lines, `"would_stop"`)
				ended = strings.Replace(ended, `"seq":12`, `"seq":`+seqOf(lines[i]), 1)
			}
			lines[i] = ended
			if _, err := run(reseal(t, lines, 0)); fine != (err == nil) || (err != nil && !strings.Contains(err.Error(), "got its answer")) {
				t.Errorf("%s, before the stop %v: %v", status, before, err)
			}
		}
	}
}

// TestStopOfARequestWithoutAConnection: it ran on after its connection
// ended.
func TestStopOfARequestWithoutAConnection(t *testing.T) {
	lines := golden(t, withdrawals)
	i := lineWith(t, lines, `"cancel":"sent"`)
	lines[i] = strings.Replace(lines[i], `"connection":"closed"`, `"connection":"not_open"`, 1)
	if _, err := run(reseal(t, lines, 0)); err != nil {
		t.Fatal(err)
	}
}

func TestSignalThatNamesNobody(t *testing.T) {
	lines := golden(t, withdrawals)
	i := lineWith(t, lines, `"jti":"evt-1"`)
	lines[i] = strings.NewReplacer(`"session":"s-1"`, `"session":""`, `"subject":"anna"`, `"subject":""`).Replace(lines[i])
	if _, err := run(reseal(t, lines, 0)); err == nil || !strings.Contains(err.Error(), "names nobody") {
		t.Fatal(err)
	}
}

// TestStopOfARequestInAGap: in observe mode a request may run although
// its decision could not be written; the gap admits to it.
func TestStopOfARequestInAGap(t *testing.T) {
	lines := golden(t, withdrawals)
	i := lineWith(t, lines, `"attempt":"0000000000000003"`)
	lines[i] = strings.Replace(lines[i], `"attempt":"0000000000000003"`, `"attempt":"00000000000000aa"`, 1)
	if _, err := run(reseal(t, append([]string(nil), lines...), 0)); err == nil {
		t.Fatal("a stop without a decision and without a gap verified")
	}
	lines[i] = `{"from":"a","hash":"","kind":"gap","missed":1,"prev":"","schema":1,"seq":` + seqOf(lines[i]) + `,"to":"b","ts":"2026-11-26T12:00:00.000Z"}`
	if _, err := run(reseal(t, lines, 0)); err != nil {
		t.Fatalf("with a gap that admits to one missing record: %v", err)
	}
}

func seqOf(line string) string {
	_, rest, _ := strings.Cut(line, `"seq":`)
	n, _, _ := strings.Cut(rest, ",")
	return n
}

// TestStopOfARequestForwardedAgainstTheRules: observe mode forwards what
// the rules refuse. After a change to enforce mode a revoked token stops
// such a request; a patch cannot, having given it nothing to take back.
func TestStopOfARequestForwardedAgainstTheRules(t *testing.T) {
	for _, x := range []struct {
		attempt, cause string
		ok             bool
	}{{"0000000000000004", "token", true}, {"0000000000000001", "patch", false}} {
		lines := golden(t, withdrawals)
		i := lineWith(t, lines, `"attempt":"`+x.attempt+`"`)
		lines[i] = strings.Replace(lines[i], `"effect":"allow"`, `"effect":"deny"`, 1)
		if _, err := run(reseal(t, lines, 0)); (err == nil) != x.ok {
			t.Errorf("%s: %v", x.cause, err)
		}
	}
}

// TestStopsHeldAgainstTheirSignal: every journal here is sealed anew. An
// honest record may be written later than the event was accepted.
func TestStopsHeldAgainstTheirSignal(t *testing.T) {
	const signal, byEvent, byToken = `"jti":"evt-1"`, `"cause":"event"`, `"cause":"token"`
	aboutAnna := []string{signal, `"session":"s-1"`, `"session":""`}
	for _, x := range []struct {
		name  string
		want  string
		edits [][]string // the line, then what to replace in it
	}{
		{"a withdrawal moved closer to the stop", "later than its signal", [][]string{{byEvent, `"withdrawn":"2026-11-26T12:00:00.000Z"`, `"withdrawn":"2026-11-26T13:00:00.000Z"`,
			`"at":"2026-11-26T12:00:00.008Z"`, `"at":"2026-11-26T13:00:00.001Z"`, `"ms":8`, `"ms":1`}}},
		{"accepted once more by another instance", "", [][]string{{byEvent, `"withdrawn":"2026-11-26T12:00:00.000Z"`, `"withdrawn":"2026-11-26T12:00:03.000Z"`,
			`"at":"2026-11-26T12:00:00.008Z"`, `"at":"2026-11-26T12:00:03.008Z"`}}},
		{"recorded an hour after it was accepted", "", [][]string{{byEvent, `"withdrawn":"2026-11-26T12:00:00.000Z"`, `"withdrawn":"2026-11-26T11:00:00.000Z"`,
			`"at":"2026-11-26T12:00:00.008Z"`, `"at":"2026-11-26T11:00:00.008Z"`}}},
		{"another person's request", "does not name", [][]string{aboutAnna, {`"attempt":"0000000000000003"`, `"principal":"anna"`, `"principal":"boris"`}}},
		{"the person's request", "", [][]string{aboutAnna}},
		{"an agent that works for itself", "", [][]string{{signal, `"session":"s-1"`, `"session":""`, `"subject":"anna"`, `"subject":"deploy-bot"`},
			{`"attempt":"0000000000000003"`, `,"principal":"anna"`, ``}}},
		{"another person of the named session", "", [][]string{{`"attempt":"0000000000000003"`, `"principal":"anna"`, `"principal":"boris"`}}},
		{"ran on after it was stopped", "ran on", [][]string{{byToken, `"attempt":"0000000000000004"`, `"attempt":"0000000000000003"`, `"action":"stopped"`, `"action":"would_stop"`,
			`"connection":"closed"`, `"connection":"left_open"`, `"at":"2026-11-26T12:00:00.008Z"`, `"at":"2026-11-26T12:00:05.008Z"`, `"ms":8`, `"ms":5008`}}},
	} {
		lines := golden(t, withdrawals)
		for _, e := range x.edits {
			i := lineWith(t, lines, e[0])
			for p := 1; p < len(e); p += 2 {
				if !strings.Contains(lines[i], e[p]) {
					t.Fatalf("%s: no %s in %s", x.name, e[p], lines[i])
				}
				lines[i] = strings.Replace(lines[i], e[p], e[p+1], 1)
			}
		}
		_, err := run(reseal(t, lines, 0))
		if (x.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), x.want)) {
			t.Errorf("%s: got %v, want %q", x.name, err, x.want)
		}
	}
}
