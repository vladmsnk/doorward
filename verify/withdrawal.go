package main

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// schemaOf is the one schema of each kind.
func schemaOf(kind string) int64 {
	if kind == "stop" || kind == "signal" {
		return 2
	}
	return 1
}

type acceptedPatch struct{ rules, ts string }

// history is what a stop or signal record is held against: the records
// before it.
type history struct {
	// attempts holds the best of each attempt's decisions.
	attempts map[string]int
	// missed is how many records gaps admit to; a stop may belong to a
	// decision among them.
	missed  int64
	patches map[string]acceptedPatch
	signals map[string]bool
	stopped map[string]bool
	// answered holds the attempts whose answer ended.
	answered map[string]bool
}

func newHistory() *history {
	return &history{attempts: map[string]int{}, patches: map[string]acceptedPatch{}, signals: map[string]bool{}, stopped: map[string]bool{}, answered: map[string]bool{}}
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
	attempt := n.get("attempt").text()
	h.attempts[attempt] = max(h.attempts[attempt], got)
}

func (h *history) outcome(n *node) error {
	attempt := n.get("attempt").text()
	if n.get("status").text() == "unknown" {
		return nil
	}
	if h.answered[attempt] = true; h.stopped[attempt+"stopped"] {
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
	attempt, action := n.get("attempt").text(), n.get("action").text()
	got, known := h.attempts[attempt]
	switch {
	// A patch takes back only what the rules had given.
	case known && (got == refused || (got == forwarded && n.get("cause").text() == "patch")):
		return errors.New("stop of a request that was not allowed and forwarded")
	case !known && h.missed == 0:
		return errors.New("stop of a request without an earlier decision")
	case !known:
		h.missed--
		h.attempts[attempt] = allowedToo
	}
	if h.stopped[attempt+action] {
		return errors.New("the same request stopped twice")
	}
	if h.stopped[attempt+action] = true; action == "stopped" && h.answered[attempt] {
		return errAnswered
	}
	if err := consistent(n); err != nil {
		return err
	}
	if !versions[n.get("rules").text()] {
		return errors.New("stop under a rule set version no patch produced")
	}
	return h.cause(n)
}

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

func (h *history) cause(n *node) error {
	source, reason := n.get("source").text(), n.get("reason").text()
	switch n.get("cause").text() {
	case "patch":
		p, ok := h.patches[source]
		if !ok || n.get("rules").text() != p.rules || n.get("withdrawn").text() != p.ts {
			return errors.New("stop whose cause is not an earlier patch with its version and time")
		}
		return h.decided(reason, n.get("rule").text())
	case "event":
		if !h.signals[source] {
			return errors.New("stop whose cause is not an earlier signal")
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
	if h.signals[jti] {
		return errors.New("signal accepted twice")
	}
	h.signals[jti] = true
	return nil
}
