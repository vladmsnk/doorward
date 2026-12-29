package main

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// schemaOf is the schema of a kind; a decision or outcome with members of
// schema 3 is written as such.
func schemaOf(kind string, n *node) int64 {
	switch {
	case kind == "stop" || kind == "signal":
		return 2
	case kind == "decision" && (n.get("targets") != nil || n.get("check") != nil):
		return 3
	case kind == "outcome" && n.get("answer") != nil:
		return 3
	}
	return 1
}

type acceptedPatch struct{ rules, ts string }

type acceptedSignal struct{ session, subject, ts string }

type attempt struct {
	best int // of its decisions
	// who the token was about, and the agent if it was about nobody else.
	who string
}

// history is what a stop or signal record is held against: the records
// before it.
type history struct {
	attempts map[string]attempt
	// missed is how many records gaps admit to; a stop may belong to a
	// decision among them.
	missed  int64
	patches map[string]acceptedPatch
	signals map[string]acceptedSignal
	// stopped holds the time of each action on an attempt.
	stopped map[string]string
	// answered holds the attempts whose answer ended.
	answered map[string]bool
}

func newHistory() *history {
	return &history{attempts: map[string]attempt{}, patches: map[string]acceptedPatch{}, signals: map[string]acceptedSignal{}, stopped: map[string]string{}, answered: map[string]bool{}}
}

const (
	refused = iota
	forwarded
	allowedToo // forwarded because the rules allowed it
)

func (h *history) decision(n *node) {
	got := refused
	if n.get("forwarded").isTrue() {
		got = forwarded
		if n.get("effect").text() == "allow" {
			got = allowedToo
		}
	}
	id, actor := n.get("attempt").text(), n.get("actor")
	who := actor.get("principal").text()
	if who == "" {
		who = actor.get("agent").text()
	}
	h.attempts[id] = attempt{max(h.attempts[id].best, got), who}
}

func (h *history) outcome(n *node) error {
	attempt := n.get("attempt").text()
	if n.get("status").text() == "unknown" {
		return nil
	}
	if h.answered[attempt] = true; h.stopped[attempt+"stopped"] != "" {
		return errAnswered
	}
	return nil
}

var errAnswered = errors.New("stop of a request that got its answer")

func (h *history) patch(n *node) {
	h.patches[n.get("digest").text()] = acceptedPatch{n.get("rules_after").text(), n.get("ts").text()}
}

// allowed lists the values of a stop record's members.
var allowed = map[string][]string{
	"action":     {"stopped", "would_stop"},
	"cause":      {"patch", "event", "token"},
	"connection": {"closed", "never_opened", "left_open", "not_open"},
	"cancel":     {"sent", "failed", "not_needed"},
	"answer":     {"none", "partial", "complete"},
}

func (h *history) stop(n *node, versions map[string]bool) error {
	for name, values := range allowed {
		if !slices.Contains(values, n.get(name).text()) {
			return fmt.Errorf("stop with an unknown %s", name)
		}
	}
	id, action := n.get("attempt").text(), n.get("action").text()
	of, known := h.attempts[id]
	got := of.best
	switch {
	// A patch takes back only what the rules had given.
	case known && (got == refused || (got == forwarded && n.get("cause").text() == "patch")):
		return errors.New("stop of a request that was not allowed and forwarded")
	case !known && h.missed == 0:
		return errors.New("stop of a request without an earlier decision")
	case !known:
		h.missed--
		h.attempts[id] = attempt{best: allowedToo}
	}
	if h.stopped[id+action] != "" {
		return errors.New("the same request stopped twice")
	}
	if h.stopped[id+action] = n.get("at").text(); action == "stopped" && h.answered[id] {
		return errAnswered
	}
	if end, on := h.stopped[id+"stopped"], h.stopped[id+"would_stop"]; end != "" && on != "" && after(on, end, time.Second) {
		return errors.New("a request that ran on after it was stopped")
	}
	if err := consistent(n); err != nil {
		return err
	}
	if !versions[n.get("rules").text()] {
		return errors.New("stop under a rule set version no patch produced")
	}
	return h.cause(n, of.who)
}

// after reports whether a is later than b by more than the slack, which
// allows for a clock that was set.
func after(a, b string, slack time.Duration) bool {
	x, err1 := time.Parse(recordTime, a)
	y, err2 := time.Parse(recordTime, b)
	return err1 == nil && err2 == nil && x.Sub(y) > slack
}

// signalSlack: another instance may accept the event once more after it
// was recorded, by a clock of its own.
const signalSlack = time.Minute

// consistent checks a stop record against itself.
func consistent(n *node) error {
	connection, answer, messages := n.get("connection").text(), n.get("answer").text(), n.get("messages").int()
	for _, name := range []string{"messages", "ms"} {
		if v := n.get(name); v == nil || v.kind != 'n' || strconv.FormatInt(v.int(), 10) != v.s {
			return fmt.Errorf("stop whose %s is not a whole number", name)
		}
	}
	observed := n.get("action").text() == "would_stop"
	if observed != (connection == "left_open") || (observed && n.get("cancel").text() != "not_needed") {
		return errors.New("stop whose action and connection differ")
	}
	if connection == "never_opened" && (answer != "none" || n.get("cancel").text() != "not_needed") {
		return errors.New("stop with an answer or a cancel on a connection never opened")
	}
	if messages < 0 || (answer == "none" && messages != 0) {
		return errors.New("stop with messages and no answer")
	}
	withdrawn, err1 := time.Parse(recordTime, n.get("withdrawn").text())
	at, err2 := time.Parse(recordTime, n.get("at").text())
	if err1 != nil || err2 != nil || n.get("ms").int() != max(0, at.Sub(withdrawn).Milliseconds()) {
		return errors.New("stop whose ms is not the time from withdrawn to at")
	}
	return nil
}

func (h *history) cause(n *node, who string) error {
	source, reason := n.get("source").text(), n.get("reason").text()
	switch n.get("cause").text() {
	case "patch":
		p, ok := h.patches[source]
		if !ok || n.get("rules").text() != p.rules || n.get("withdrawn").text() != p.ts {
			return errors.New("stop whose cause is not an earlier patch with its version and time")
		}
		return h.decided(reason, n.get("rule").text())
	case "event":
		s, ok := h.signals[source]
		if !ok {
			return errors.New("stop whose cause is not an earlier signal")
		}
		if after(n.get("withdrawn").text(), s.ts, signalSlack) {
			return errors.New("stop whose withdrawal is later than its signal")
		}
		if s.session == "" && who != "" && who != s.subject {
			return errors.New("stop of a request of a person the signal does not name")
		}
	case "token":
		if source != "" {
			return errors.New("stop by a token check with a source")
		}
	}
	if reason != "token_revoked" || n.get("rule").text() != "" {
		return errors.New("stop by the identity provider with a rule or another reason")
	}
	return nil
}

// decided checks why a rule set denies a request that one before allowed.
func (h *history) decided(reason, rule string) error {
	switch reason {
	case "not_allowed", "identity_not_verified":
		if rule != "" {
			return errors.New("stop with a rule although none denied the request")
		}
		return nil
	case "denied_by_rule":
		of, _, ok := strings.Cut(rule, "/")
		for digest := range h.patches {
			if ok && len(of) == 12 && strings.HasPrefix(digest, of) {
				return nil
			}
		}
		return errors.New("stop by a rule of no earlier patch")
	default:
		return errors.New("stop by a patch without the reason of a decision")
	}
}

func (h *history) signal(n *node) error {
	jti, subject, before := n.get("jti").text(), n.get("subject").text(), n.get("before").text()
	if jti == "" || n.get("issuer").text() == "" || len(n.get("sha256").text()) != 64 {
		return errors.New("signal without its id, issuer or hash")
	}
	if !slices.Contains([]string{"session-revoked", "account-disabled", "account-purged"}, n.get("event").text()) {
		return errors.New("signal of an unknown event")
	}
	if n.get("session").text() == "" && subject == "" {
		return errors.New("signal that names nobody")
	}
	if _, err := time.Parse(recordTime, before); subject != "" && err != nil {
		return errors.New("signal about a person without a time")
	}
	if _, ok := h.signals[jti]; ok {
		return errors.New("signal accepted twice")
	}
	h.signals[jti] = acceptedSignal{n.get("session").text(), subject, n.get("ts").text()}
	return nil
}
