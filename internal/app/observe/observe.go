// Package observe is Mode A's use case: record a call, then let it pass.
// Nothing here can refuse a call.
package observe

import (
	"context"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/attribution"
	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/record"
	"github.com/vladmsnk/doorward/internal/domain/redact"
)

// Journal is where records go. Append returns once the record is durable.
type Journal interface {
	Append(ctx context.Context, r record.Record) error
}

type Service struct {
	Server    string // the upstream's configured name
	Journal   Journal
	Now       func() time.Time
	AttemptID func() string
}

// Call is one request body as it arrived.
type Call struct {
	Body []byte
	// TooLarge says the body exceeded the size limit and was not read.
	TooLarge    bool
	Traceparent string
	// Authorization and UserAgent are the request's headers of those
	// names. Authorization is read for attribution and kept nowhere.
	Authorization string
	UserAgent     string
}

// Record writes the decision record of a call and returns its attempt ID.
// A message that gets no record returns "". An error means the record was
// not written; the caller forwards the call all the same (F-1).
func (s *Service) Record(ctx context.Context, call Call) (string, error) {
	decision := s.decision(call)
	if decision == nil {
		return "", nil
	}
	if err := s.Journal.Append(ctx, decision); err != nil {
		return "", err
	}
	return decision.AttemptID, nil
}

func (s *Service) decision(call Call) *record.Decision {
	msg := message.Message{Kind: message.Unreadable, Reason: record.ReasonTooLarge}
	if !call.TooLarge {
		msg = message.Read(call.Body)
	}
	if msg.Kind == message.Notification || msg.Kind == message.Response {
		return nil
	}
	d := &record.Decision{
		Header:    record.Header{TS: record.Timestamp(s.Now())},
		Mode:      record.ModeObserve,
		AttemptID: s.AttemptID(),
		Actor: attribution.Actor(attribution.Claims{
			Authorization: call.Authorization,
			UserAgent:     call.UserAgent,
			ClientName:    msg.ClientName,
		}),
		Target:           record.Target{Server: s.Server},
		Request:          record.Request{Parse: record.ParseOK, Method: msg.Method},
		WouldDecision:    record.Verdict{Effect: record.EffectNotEvaluated},
		EnforcedDecision: record.Verdict{Effect: record.EffectAllow},
	}
	if !call.TooLarge {
		d.Request.BodySHA256 = record.DigestOf(call.Body)
	}
	if traceparentWellFormed(call.Traceparent) {
		d.Correlation = &record.Correlation{Traceparent: call.Traceparent}
	}
	if msg.Kind == message.Unreadable {
		d.Request.Parse, d.Request.Reason = record.ParseUnparsed, msg.Reason
		return d
	}
	if msg.Tool != "" {
		s.describeToolCall(d, msg)
	}
	return d
}

func (s *Service) describeToolCall(d *record.Decision, msg message.Message) {
	d.Target.Tool, d.Target.OperationTier = msg.Tool, record.TierUnreviewed
	// message.Read accepted the body, so its arguments are JSON.
	view, err := redact.View(msg.Arguments)
	if err != nil {
		return
	}
	d.Args = &record.Args{RedactedView: view}

	digest, errDigest := record.ArgumentsDigest(msg.Arguments)
	op, errOp := record.LogicalOpID(s.Server, msg.Tool, msg.Arguments)
	if errDigest != nil || errOp != nil {
		// Arguments without a canonical form get neither hash (P-1).
		d.Request.Parse, d.Request.Reason = record.ParseArgsNotCanonical, record.ReasonNumberNotExact
		return
	}
	d.Args.SHA256OfCanonical, d.LogicalOpID = digest, op
}

// traceparentWellFormed checks the W3C format version-traceid-parentid-flags
// in lower-case hex: 2-32-16-2 digits.
func traceparentWellFormed(value string) bool {
	parts := strings.Split(value, "-")
	if len(parts) != 4 {
		return false
	}
	for i, length := range []int{2, 32, 16, 2} {
		if len(parts[i]) != length || strings.Trim(parts[i], "0123456789abcdef") != "" {
			return false
		}
	}
	return true
}
