package gateway

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/message"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Question is what a model is told about a call the rules allow. All of
// it but Purpose may be written by an attacker.
type Question struct {
	// Answers says that Today is set and that Earlier holds arguments and
	// answers.
	Answers bool   `json:"-"`
	Today   string `json:"today,omitempty"`
	Agent   string `json:"agent"`
	// Purpose is what the configuration says the agent is for.
	Purpose string `json:"purpose,omitempty"`
	Person  string `json:"person,omitempty"`
	// Task is what the agent's program says it was asked to do.
	Task    string          `json:"task,omitempty"`
	Server  string          `json:"server"`
	Targets []record.Target `json:"targets"`
	Args    string          `json:"arguments"`
	// Earlier are the agent's last calls for the same person and task.
	Earlier []EarlierCall `json:"earlier_calls,omitempty"`
}

// EarlierCall is one of them. Answer is an excerpt of what the tool gave
// back, which a stranger may have written.
type EarlierCall struct {
	Server string `json:"server"`
	Op     string `json:"op"`
	Object string `json:"object,omitempty"`
	Effect string `json:"effect"`
	Args   string `json:"arguments,omitempty"`
	Answer string `json:"answer,omitempty"`
}

// Reviewer asks a model for a verdict and a short reason.
type Reviewer interface {
	Review(ctx context.Context, q Question) (verdict, reason string, err error)
}

// Review configures the model's check. Tiers are the tiers it is asked
// about, OnFailure is what happens without an answer.
type Review struct {
	Reviewer  Reviewer
	Model     string
	Tiers     []string
	Purposes  map[string]string
	OnFailure string
	Timeout   time.Duration
	// Answers shows the model what the agent read before.
	Answers bool
}

const (
	maxTask   = 2000
	maxArgs   = 6000
	maxReason = 300
)

const reasonNotWhole = "not asked: the arguments are too long to be shown whole"

// ReviewWith turns the model's check on.
func (g *Gateway) ReviewWith(r Review) { g.review = &r }

// ask puts a call the rules allow to the model, unless a person already
// said yes to exactly this call.
func (g *Gateway) ask(ctx context.Context, d policy.Decision, call policy.Call, m message.Message, state *policy.State, task string) (policy.Decision, *record.Check) {
	if g.review == nil || !d.Enforced || d.Effect != policy.Allow || d.Reason != policy.ReasonAllowed || !g.review.covers(call) {
		return d, nil
	}
	if m.ArgsRecord != nil && state.Approved(call, m.ArgsRecord.SHA256, g.now()) {
		return d, &record.Check{Verdict: record.CheckApproved}
	}
	task = clip(task, maxTask)
	check := &record.Check{}
	if task != "" {
		check.Task = record.HashOf([]byte(task))
	}
	args, whole := argsText(m)
	if !whole {
		check.Verdict, check.Reason = policy.VerdictAsk, reasonNotWhole
		return policy.Reviewed(d, check.Verdict, g.review.OnFailure), check
	}
	check.Model = g.review.Model
	q := Question{Agent: call.Agent, Purpose: g.review.Purposes[call.Agent], Person: call.Person, Task: task, Server: call.Server,
		Targets: targetsOf(call), Args: args}
	if past := g.earlier.of(historyKey(call, task), g.now()); g.review.Answers {
		q.Answers, q.Today = true, g.now().UTC().Format(time.DateOnly)
		q.Earlier = withAnswers(past, valuesIn(m.Args))
	} else {
		q.Earlier = withoutAnswers(past)
	}
	limited, cancel := context.WithTimeout(ctx, g.review.Timeout)
	defer cancel()
	started := time.Now()
	verdict, reason, err := g.review.Reviewer.Review(limited, q)
	check.MS = time.Since(started).Milliseconds()
	if err != nil || !slices.Contains([]string{policy.VerdictPass, policy.VerdictDeny, policy.VerdictAsk}, verdict) {
		verdict, reason = policy.VerdictFailed, ""
	}
	check.Verdict, check.Reason = verdict, clip(reason, maxReason)
	return policy.Reviewed(d, verdict, g.review.OnFailure), check
}

func (r *Review) covers(c policy.Call) bool {
	return slices.Contains(r.Tiers, c.Tier) || slices.ContainsFunc(c.Also, func(t domcat.Target) bool { return slices.Contains(r.Tiers, t.Tier) })
}

// argsText gives the arguments for the model, and false if it would not
// see all of them: the tool gets the rest too, so harm could hide there.
func argsText(m message.Message) (string, bool) {
	s := argsJSON(m)
	return s, s != "" && len(s) <= maxArgs
}

// argsJSON is empty for arguments that cannot be written down.
func argsJSON(m message.Message) string {
	if m.Args == nil {
		return "{}"
	}
	b, err := canonical.EncodeLossy(m.Args)
	if err != nil {
		return ""
	}
	return string(b)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + " [cut]"
}

func targetsOf(c policy.Call) []record.Target {
	var out []record.Target
	for _, t := range append([]domcat.Target{c.Target}, c.Also...) {
		out = append(out, record.Target{Op: t.Op, Object: t.Object, Tier: t.Tier})
	}
	return out
}
