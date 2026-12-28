// Package record defines journal records, their hash and their chain
// (spec/record.md).
package record

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

const (
	KindDecision = "decision"
	KindOutcome  = "outcome"
	KindPatch    = "patch"
	KindTrust    = "trust"
	KindCatalog  = "catalog"
	KindGap      = "gap"
	KindStop     = "stop"
	KindSignal   = "signal"
)

// schemaOf gives the schema of a kind: a kind added later never changes
// how an earlier one is written (I-12). A decision or an
// outcome that says more than schema 1 can hold is written as schema 3.
func schemaOf(kind string, extended bool) int {
	switch {
	case kind == KindStop || kind == KindSignal:
		return 2
	case (kind == KindDecision || kind == KindOutcome) && extended:
		return 3
	}
	return 1
}

// Genesis is the prev of the first record.
var Genesis = strings.Repeat("0", 64)

type Head struct {
	Schema int    `json:"schema"`
	Seq    int64  `json:"seq"`
	Prev   string `json:"prev"`
	TS     string `json:"ts"`
	Kind   string `json:"kind"`
	Hash   string `json:"hash,omitempty"`
}

func (h *Head) head() *Head { return h }

// Record is any record kind of this package.
type Record interface {
	head() *Head
	kind() string
}

type Actor struct {
	Agent     string `json:"agent"`
	Principal string `json:"principal"`
	Client    string `json:"client"`
	Grade     string `json:"grade"`
}

type Args struct {
	Shape    any    `json:"shape"`
	SHA256   string `json:"sha256,omitempty"`
	Withheld string `json:"withheld,omitempty"`
}

// Target is one of several things a call does.
type Target struct {
	Op     string `json:"op"`
	Object string `json:"object,omitempty"`
	Tier   string `json:"tier"`
}

type Decision struct {
	Head
	Attempt    string   `json:"attempt"`
	Server     string   `json:"server"`
	Method     string   `json:"method"`
	Op         string   `json:"op"`
	Object     string   `json:"object,omitempty"`
	Tier       string   `json:"tier"`
	Readable   bool     `json:"readable"`
	Unreadable string   `json:"unreadable,omitempty"`
	Actor      Actor    `json:"actor"`
	Args       *Args    `json:"args,omitempty"`
	Rules      string   `json:"rules"`
	Effect     string   `json:"effect"`
	Rule       string   `json:"rule"`
	Reason     string   `json:"reason"`
	Enforced   bool     `json:"enforced"`
	Forwarded  bool     `json:"forwarded"`
	Watch      []string `json:"watch,omitempty"`
	// Targets is all that a call does, when that is more than one thing.
	Targets []Target `json:"targets,omitempty"`
	// Check is what a model said of a call the rules allowed.
	Check *Check `json:"check,omitempty"`
}

func (d *Decision) extended() bool { return len(d.Targets) > 0 || d.Check != nil }

// CheckApproved is the verdict when a person had already said yes to the
// call, so no model was asked.
const CheckApproved = "approved"

type Check struct {
	Model   string `json:"model,omitempty"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
	MS      int64  `json:"ms"`
	// Task is the SHA-256 of the task the model was told.
	Task string `json:"task,omitempty"`
}

// Reasons of a decision about the token alone, before any rule.
const (
	ReasonUnauthenticated = "unauthenticated"
	ReasonTokenRevoked    = "token_revoked"
)

// Authenticated is false for a call refused for its token: it may name an
// agent that did not send it, and is evidence against nobody (T-7, T-19).
func (d *Decision) Authenticated() bool {
	return d.Reason != ReasonUnauthenticated && d.Reason != ReasonTokenRevoked
}

// Reasons of an enforced refusal that says nothing about the call.
const (
	// ReasonRulesStale: the rule set could not be refreshed, so a patch may
	// be missing (F-13).
	ReasonRulesStale = "rules_stale"
	// ReasonUnreachable: nobody could say whether the token still stands
	// (F-15).
	ReasonUnreachable = "provider_unreachable"
	// ReasonResume: the agent asked for the rest of an answer
	// (Last-Event-ID) that was stopped.
	ReasonResume = "resume_after_stop"
	// ReasonUnanswered: the agent left too many calls without waiting for
	// their answers.
	ReasonUnanswered = "too_many_unanswered"
	// ReasonIDInUse: a request with that id runs in the session.
	ReasonIDInUse = "id_in_use"
	// ReasonAnswerUnchecked: the agent asked for the rest of an answer on a
	// server whose answers are looked at (spec/answers.md).
	ReasonAnswerUnchecked = "answer_unchecked"
)

var notAboutTheCall = []string{ReasonRulesStale, ReasonUnreachable, ReasonResume, ReasonUnanswered, ReasonIDInUse, ReasonAnswerUnchecked}

// AboutTheCall is false for a call refused whatever it was, which any
// agent may retry: no sign of misuse.
func (d *Decision) AboutTheCall() bool {
	return !slices.Contains(notAboutTheCall, d.Reason)
}

// StatusUnknown is the status of an outcome without a complete answer.
const StatusUnknown = "unknown"

type Outcome struct {
	Head
	Attempt string `json:"attempt"`
	Status  string `json:"status"`
	HTTP    int    `json:"http"`
	MS      int64  `json:"ms"`
	// Answer is what became of an answer whose things were looked at.
	Answer *Answer `json:"answer,omitempty"`
}

func (o *Outcome) extended() bool { return o.Answer != nil }

const (
	AnswerPassed        = "passed"
	AnswerWithheld      = "withheld"
	AnswerWouldWithhold = "would_withhold"

	// AnswerNotAllowed: the answer holds a thing the rules do not open.
	AnswerNotAllowed = "answer_not_allowed"
)

// Answer names the first thing that was not allowed, and the rule that
// denies it, if one does.
type Answer struct {
	Effect string `json:"effect"`
	Reason string `json:"reason,omitempty"`
	Things int64  `json:"things"`
	Op     string `json:"op,omitempty"`
	Object string `json:"object,omitempty"`
	Rule   string `json:"rule,omitempty"`
}

type Patch struct {
	Head
	Digest      string `json:"digest"`
	JWS         string `json:"jws"`
	KID         string `json:"kid"`
	Class       string `json:"class"`
	RulesBefore string `json:"rules_before"`
	RulesAfter  string `json:"rules_after"`
}

type TrustKey struct {
	KID       string   `json:"kid"`
	Role      string   `json:"role"`
	Classes   []string `json:"classes"`
	PublicKey string   `json:"public_key"`
	MaxTTLS   int64    `json:"max_ttl_s"`
	// RetiredAfter is the last seq at which the key's patches count; 0
	// when it is not retired.
	RetiredAfter int64 `json:"retired_after,omitempty"`
}

type Trust struct {
	Head
	Keys []TrustKey `json:"keys"`
}

type Tool struct {
	Name        string `json:"name"`
	Digest      string `json:"digest"`
	ReadOnly    bool   `json:"read_only"`
	Destructive bool   `json:"destructive"`
}

type Catalog struct {
	Head
	Server string `json:"server"`
	Tools  []Tool `json:"tools"`
}

type Gap struct {
	Head
	Missed int64  `json:"missed"`
	From   string `json:"from"`
	To     string `json:"to"`
}

// Values of a stop record's members (spec/record.md).
const (
	Stopped   = "stopped"
	WouldStop = "would_stop"

	CausePatch = "patch"
	CauseEvent = "event"
	CauseToken = "token"

	ConnClosed      = "closed"
	ConnNeverOpened = "never_opened"
	ConnLeftOpen    = "left_open"
	ConnNotOpen     = "not_open"

	CancelSent      = "sent"
	CancelFailed    = "failed"
	CancelNotNeeded = "not_needed"

	AnswerNone     = "none"
	AnswerPartial  = "partial"
	AnswerComplete = "complete"
)

// Stop says what doorward did to a running request that lost its right.
// It never says what the tool server did (W-5).
type Stop struct {
	Head
	Attempt    string `json:"attempt"`
	Action     string `json:"action"`
	Cause      string `json:"cause"`
	Source     string `json:"source"`
	Rules      string `json:"rules"`
	Rule       string `json:"rule"`
	Reason     string `json:"reason"`
	Withdrawn  string `json:"withdrawn"`
	At         string `json:"at"`
	MS         int64  `json:"ms"`
	Connection string `json:"connection"`
	Cancel     string `json:"cancel"`
	Answer     string `json:"answer"`
	Messages   int64  `json:"messages"`
}

// Signal is an accepted security event from the identity provider. The
// event itself is not kept: it may name a person in words, and a record
// cannot be erased (I-11).
type Signal struct {
	Head
	JTI     string `json:"jti"`
	Issuer  string `json:"issuer"`
	Event   string `json:"event"`
	Session string `json:"session"`
	Subject string `json:"subject"`
	Before  string `json:"before"`
	SHA256  string `json:"sha256"`
}

func (*Decision) kind() string { return KindDecision }
func (*Outcome) kind() string  { return KindOutcome }
func (*Patch) kind() string    { return KindPatch }
func (*Trust) kind() string    { return KindTrust }
func (*Catalog) kind() string  { return KindCatalog }
func (*Gap) kind() string      { return KindGap }
func (*Stop) kind() string     { return KindStop }
func (*Signal) kind() string   { return KindSignal }

// TimeLayout is the layout of a record's ts.
const TimeLayout = "2006-01-02T15:04:05.000Z"

// Time formats t as records hold it.
func Time(t time.Time) string {
	return t.UTC().Format(TimeLayout)
}

// Seal fills r's head as the record after (prevSeq, prevHash) and returns
// its canonical line.
func Seal(r Record, prevSeq int64, prevHash string, ts time.Time) ([]byte, error) {
	h := r.head()
	more, can := r.(interface{ extended() bool })
	*h = Head{Schema: schemaOf(r.kind(), can && more.extended()), Seq: prevSeq + 1, Prev: prevHash, TS: Time(ts), Kind: r.kind()}
	body, err := canonical.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("record: %w", err)
	}
	h.Hash = HashOf(body)
	line, err := canonical.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("record: %w", err)
	}
	if _, err := Decode(line); err != nil {
		h.Hash = ""
		return nil, err
	}
	return line, nil
}

func HashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

var (
	ErrNotCanonical = errors.New("record: line is not canonical")
	ErrHash         = errors.New("record: hash does not match")
	ErrMembers      = errors.New("record: unknown or missing member")
	ErrKind         = errors.New("record: unknown kind")
)

var members = map[string][]string{
	KindDecision: {"attempt", "server", "method", "op", "object?", "tier", "readable", "unreadable?", "actor", "args?", "rules", "effect", "rule", "reason", "enforced", "forwarded", "watch?"},
	KindOutcome:  {"attempt", "status", "http", "ms"},
	KindPatch:    {"digest", "jws", "kid", "class", "rules_before", "rules_after"},
	KindTrust:    {"keys"},
	KindCatalog:  {"server", "tools"},
	KindGap:      {"missed", "from", "to"},
	KindStop:     {"attempt", "action", "cause", "source", "rules", "rule", "reason", "withdrawn", "at", "ms", "connection", "cancel", "answer", "messages"},
	KindSignal:   {"jti", "issuer", "event", "session", "subject", "before", "sha256"},
}

var headMembers = []string{"schema", "seq", "prev", "ts", "kind", "hash"}

// Decode checks one line on its own: canonical, members of its kind, hash.
// It returns the head; DecodeAs fills a typed record.
func Decode(line []byte) (Head, error) {
	v, err := canonical.Parse(line)
	if err != nil || !v.IsObject() {
		return Head{}, ErrNotCanonical
	}
	again, err := canonical.Encode(v)
	if err != nil || string(again) != string(line) {
		return Head{}, ErrNotCanonical
	}
	kind := v.Get("kind")
	if kind == nil || !kind.IsString() {
		return Head{}, ErrMembers
	}
	want, ok := members[kind.Str()]
	if !ok {
		return Head{}, ErrKind
	}
	extended := kind.Str() == KindDecision && (v.Get("targets") != nil || v.Get("check") != nil)
	if extended {
		want = append(slices.Clone(want), "targets?", "check?")
	}
	if kind.Str() == KindOutcome && v.Get("answer") != nil {
		extended, want = true, append(slices.Clone(want), "answer")
	}
	if !hasMembers(v, append(append([]string{}, headMembers...), want...)) {
		return Head{}, ErrMembers
	}
	var h Head
	if err := json.Unmarshal(line, &h); err != nil {
		return Head{}, ErrMembers
	}
	if h.Schema != schemaOf(h.Kind, extended) {
		return Head{}, ErrMembers
	}
	without := v.Members()[:0:0]
	for _, m := range v.Members() {
		if m.Name != "hash" {
			without = append(without, m)
		}
	}
	body, err := canonical.Encode(canonical.NewObject(without))
	if err != nil || HashOf(body) != h.Hash {
		return Head{}, ErrHash
	}
	return h, nil
}

func hasMembers(v *canonical.Value, allowed []string) bool {
	required := map[string]bool{}
	optional := map[string]bool{}
	for _, a := range allowed {
		if name, ok := strings.CutSuffix(a, "?"); ok {
			optional[name] = true
		} else {
			required[name] = true
		}
	}
	found := 0
	for _, m := range v.Members() {
		switch {
		case required[m.Name]:
			found++
		case optional[m.Name]:
		default:
			return false
		}
	}
	return found == len(required)
}

// DecodeAs checks a line and decodes it into r, which must be of the
// line's kind.
func DecodeAs(line []byte, r Record) error {
	h, err := Decode(line)
	if err != nil {
		return err
	}
	if h.Kind != r.kind() {
		return ErrKind
	}
	return json.Unmarshal(line, r)
}
