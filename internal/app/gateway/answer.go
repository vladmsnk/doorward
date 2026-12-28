package gateway

import (
	"github.com/vladmsnk/doorward/internal/domain/canonical"
	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// described gives what the confirmation says of the answers to a call.
func (g *Gateway) described(s *policy.State, c policy.Call) []domcat.Answer {
	return domcat.InForce(g.cat.Tool(c.Server, c.Tool), s.Confirmation(c.Server, c.Tool)).AnswersOf(c.Op)
}

// checksAnswers reports whether any answer of the server is looked at.
func (g *Gateway) checksAnswers(s *policy.State, server string) bool {
	for _, c := range s.Confirmations {
		if c.Server == server && len(c.Answers) > 0 && domcat.InForce(g.cat.Tool(server, c.Op), &c) != nil {
			return true
		}
	}
	return false
}

// ChecksAnswer reports whether the answer to a forwarded request is to be
// looked at, and Holds whether the agent has to wait for that.
func (v Verdict) ChecksAnswer() bool {
	return v.Forward && v.tracked != nil && len(v.tracked.described) > 0
}
func (v Verdict) Holds() bool { return v.ChecksAnswer() && v.InjectCredential }

// Unread is the finding for an answer nobody could read.
func Unread(v Verdict, reason string) *record.Answer {
	return &record.Answer{Effect: withhold(v), Reason: reason}
}

func withhold(v Verdict) string {
	if v.Holds() {
		return record.AnswerWithheld
	}
	return record.AnswerWouldWithhold
}

// CheckAnswer puts every thing a message of the tool server holds to the
// rules, as a call of its own (spec/answers.md). It gives nil for a
// message that is no result.
func (g *Gateway) CheckAnswer(v Verdict, msg []byte) *record.Answer {
	contents, free, ok := message.Contents(msg)
	switch {
	case !ok:
		return Unread(v, domcat.AnswerNotRead)
	case free:
		return nil
	}
	return g.judgeAnswer(v, contents)
}

func (g *Gateway) judgeAnswer(v Verdict, contents []*canonical.Value) *record.Answer {
	things, reason := domcat.Things(v.tracked.described, contents)
	if reason != "" {
		return Unread(v, reason)
	}
	state, now := g.stateFor(v.tracked.call.Server, g.rules.Current()), g.now()
	out := &record.Answer{Effect: record.AnswerPassed, Things: int64(len(things))}
	for _, t := range things {
		call := v.tracked.call
		op := state.Operation(call.Server, t.Op, g.cat.Tool)
		call.Also = nil
		call.Target = domcat.Target{Op: t.Op, Tool: op.Tool, Tier: op.Tier, Object: t.Object, HasObject: true, Built: true}
		if d := policy.Decide(call, state, now); d.Effect != policy.Allow {
			out.Effect, out.Reason = withhold(v), record.AnswerNotAllowed
			out.Op, out.Object, out.Rule = t.Op, t.Object, d.Rule
			return out
		}
	}
	return out
}
