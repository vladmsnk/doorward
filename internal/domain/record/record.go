// Package record defines the lines of the journal and how they are
// chained. The schema is in spec/record.md.
package record

import (
	"encoding/json"
	"time"
)

const SchemaVersion = "1.0"

type Kind string

const (
	KindDecision Kind = "call.decision"
	KindOutcome  Kind = "call.outcome"
	KindGap      Kind = "gap"
)

// Record is one of *Decision, *Outcome and *Gap.
type Record interface {
	header() *Header
	kind() Kind
}

// Header holds the members every record has. Seal fills all of them
// except TS.
type Header struct {
	SchemaVersion string    `json:"schema_version"`
	Kind          Kind      `json:"kind"`
	Seq           uint64    `json:"seq"`
	PrevHash      Digest    `json:"prev_hash"`
	TS            Timestamp `json:"ts"`
	Hash          Digest    `json:"hash,omitempty"`
}

// Timestamp is written in UTC with exactly three decimals, so that one
// instant has one text.
type Timestamp time.Time

const timestampLayout = "2006-01-02T15:04:05.000Z"

func (t Timestamp) MarshalJSON() ([]byte, error) {
	return []byte(`"` + time.Time(t).UTC().Format(timestampLayout) + `"`), nil
}

// UnmarshalJSON accepts the one text MarshalJSON writes and no other.
func (t *Timestamp) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	parsed, err := time.Parse(timestampLayout, text)
	if err != nil {
		return err
	}
	*t = Timestamp(parsed)
	return nil
}

type Mode string

const (
	ModeObserve Mode = "observe"
	ModeEnforce Mode = "enforce"
)

type Decision struct {
	Header
	Mode             Mode         `json:"mode"`
	AttemptID        string       `json:"attempt_id"`
	LogicalOpID      Digest       `json:"logical_op_id,omitempty"`
	Actor            Actor        `json:"actor"`
	Target           Target       `json:"target"`
	Request          Request      `json:"request"`
	Args             *Args        `json:"args,omitempty"`
	RuleSetVersion   string       `json:"rule_set_version,omitempty"`
	WouldDecision    Verdict      `json:"would_decision"`
	EnforcedDecision Verdict      `json:"enforced_decision"`
	Correlation      *Correlation `json:"correlation,omitempty"`
}

func (d *Decision) header() *Header { return &d.Header }
func (d *Decision) kind() Kind      { return KindDecision }

type Grade string

const (
	GradeAsserted      Grade = "asserted"
	GradeIDPVerified   Grade = "idp-verified"
	GradeIDPVerifiedMF Grade = "idp-verified+mfa"
	GradeDeviceBound   Grade = "device-bound"
	GradeDeviceBoundHW Grade = "device-bound-hw"
)

// Actor leaves out what is not known: nothing is inferred (I-1).
type Actor struct {
	Agent      string `json:"agent,omitempty"`
	Principal  string `json:"principal,omitempty"`
	OnBehalfOf string `json:"on_behalf_of,omitempty"`
	Device     string `json:"device,omitempty"`
	Grade      Grade  `json:"grade"`
}

type Tier string

const (
	TierRead       Tier = "read"
	TierWrite      Tier = "write"
	TierCritical   Tier = "critical"
	TierUnreviewed Tier = "unreviewed"
)

type Target struct {
	Server        string `json:"server"`
	Tool          string `json:"tool,omitempty"`
	OperationTier Tier   `json:"operation_tier,omitempty"`
}

type Parse string

const (
	ParseOK               Parse = "ok"
	ParseArgsNotCanonical Parse = "args_not_canonical"
	ParseUnparsed         Parse = "unparsed"
)

type ParseReason string

const (
	ReasonInvalidJSON    ParseReason = "invalid_json"
	ReasonInvalidUTF8    ParseReason = "invalid_utf8"
	ReasonDuplicateKey   ParseReason = "duplicate_key"
	ReasonNotJSONRPC     ParseReason = "not_jsonrpc"
	ReasonBatch          ParseReason = "batch"
	ReasonTooLarge       ParseReason = "too_large"
	ReasonNumberNotExact ParseReason = "number_not_exact"
)

type Request struct {
	Parse      Parse       `json:"parse"`
	Reason     ParseReason `json:"reason,omitempty"`
	Method     string      `json:"method,omitempty"`
	BodySHA256 Digest      `json:"body_sha256,omitempty"`
}

// Args never holds argument values (I-11).
type Args struct {
	RedactedView      RawJSON `json:"redacted_view"`
	SHA256OfCanonical Digest  `json:"sha256_of_canonical,omitempty"`
}

// RawJSON is JSON text placed in a record as it is.
type RawJSON []byte

func (r RawJSON) MarshalJSON() ([]byte, error) { return r, nil }

func (r *RawJSON) UnmarshalJSON(data []byte) error {
	*r = append((*r)[:0], data...)
	return nil
}

type Effect string

const (
	EffectAllow            Effect = "allow"
	EffectDeny             Effect = "deny"
	EffectApprovalRequired Effect = "approval_required"
	EffectError            Effect = "error"
	EffectNotEvaluated     Effect = "not_evaluated"
)

type Verdict struct {
	Effect     Effect `json:"effect"`
	RuleID     string `json:"rule_id,omitempty"`
	ReasonCode string `json:"reason_code,omitempty"`
}

type Correlation struct {
	Traceparent string `json:"traceparent"`
}

type Outcome struct {
	Header
	AttemptID string `json:"attempt_id"`
	Forwarded bool   `json:"forwarded"`
	Result    Result `json:"outcome"`
}

func (o *Outcome) header() *Header { return &o.Header }
func (o *Outcome) kind() Kind      { return KindOutcome }

type Status string

const (
	StatusOK        Status = "ok"
	StatusToolError Status = "tool_error"
	StatusRPCError  Status = "rpc_error"
	StatusHTTPError Status = "http_error"
	StatusNotSent   Status = "not_sent"
	StatusUnknown   Status = "unknown"
)

// Result never holds the upstream's message or any result content.
type Result struct {
	Status        Status `json:"status"`
	UpstreamError string `json:"upstream_error,omitempty"`
	LatencyMS     *int64 `json:"latency_ms,omitempty"`
}

type Gap struct {
	Header
	FromTS     Timestamp `json:"from_ts"`
	ToTS       Timestamp `json:"to_ts"`
	Unrecorded *uint64   `json:"unrecorded,omitempty"`
	Reason     string    `json:"reason"`
}

func (g *Gap) header() *Header { return &g.Header }
func (g *Gap) kind() Kind      { return KindGap }
