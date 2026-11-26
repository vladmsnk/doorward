package patch

import (
	"slices"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/identity"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Check codes of spec/patch.md.
const (
	CodeMalformed         = "malformed"
	CodeEmpty             = "empty"
	CodeNotCanonical      = "not_canonical"
	CodeBadSignature      = "bad_signature"
	CodeUnknownKey        = "unknown_key"
	CodeClassNotAllowed   = "class_not_allowed"
	CodeGuardianWidens    = "guardian_widens"
	CodeExpiryRequired    = "expiry_required"
	CodeTTLTooLong        = "ttl_too_long"
	CodeExpired           = "expired"
	CodeEvidenceRequired  = "evidence_required"
	CodeEvidenceUnknown   = "evidence_unknown"
	CodeEvidenceUnproven  = "evidence_unverified"
	CodeAgentNotEvidenced = "agent_not_in_evidence"
	CodeWildcardAgent     = "wildcard_agent"
	CodeSelfTestRequired  = "self_test_required"
	CodeSelfTestFailed    = "self_test_failed"
	CodeRevokeUnknown     = "revoke_unknown"
	CodeRevokeTwice       = "revoke_twice"
	CodeUnknownServer     = "unknown_server"
)

// Context is what the checker knows about the journal and configuration.
type Context struct {
	State *policy.State
	// Accepted maps the digest of every accepted patch to its class.
	Accepted map[string]string
	Revoked  map[string]bool
	Servers  map[string]bool
	// Evidence returns the decision record with a seq, if there is one.
	Evidence func(seq int64) (record.Decision, bool)
	// Tier gives the tier of an operation under a rule set, for self-tests.
	Tier func(s *policy.State, server, op string) string
	// ProposalTTL bounds the expiry of an unsigned proposal.
	ProposalTTL time.Duration
	Now         time.Time
	// RequireVerified: an issuer is configured, so evidence must name
	// agents whose token was verified.
	RequireVerified bool
}

// Check returns every code that applies to p. signer is nil for a
// proposal, which is checked as if a guardian had signed it.
func Check(p Patch, digest string, signer *Key, c Context) []string {
	var codes []string
	add := func(code string) {
		if !slices.Contains(codes, code) {
			codes = append(codes, code)
		}
	}
	guardian := signer == nil || signer.Role == RoleGuardian
	if guardian && (p.Class == Widen || p.Class == Revoke || p.Class == Settings) {
		add(CodeGuardianWidens)
	}
	if signer != nil && !signer.May(p.Class) {
		add(CodeClassNotAllowed)
	}
	var expires time.Time
	if p.Expires != "" {
		expires, _ = time.Parse(time.RFC3339, p.Expires)
		if !expires.After(c.Now) {
			add(CodeExpired)
		}
	}
	if guardian {
		maxTTL := c.ProposalTTL
		if signer != nil {
			maxTTL = signer.MaxTTL
		}
		switch {
		case p.Expires == "":
			add(CodeExpiryRequired)
		case expires.Sub(c.Now) > maxTTL:
			add(CodeTTLTooLong)
		}
		checkEvidence(p, c, add)
		if p.SelfTest == nil || len(p.SelfTest.Deny)+len(p.SelfTest.Allow) == 0 {
			add(CodeSelfTestRequired)
		}
	}
	for _, r := range p.Rules {
		if !c.Servers[r.Server] {
			add(CodeUnknownServer)
		}
	}
	for _, m := range p.Modes {
		if !c.Servers[m.Server] {
			add(CodeUnknownServer)
		}
	}
	for _, cf := range p.Catalog {
		if !c.Servers[cf.Server] {
			add(CodeUnknownServer)
		}
	}
	if p.Class == Revoke {
		switch class, ok := c.Accepted[p.Revoke]; {
		case !ok || (class != Widen && class != Narrow && class != ObserveC):
			add(CodeRevokeUnknown)
		case c.Revoked[p.Revoke]:
			add(CodeRevokeTwice)
		}
	}
	if p.SelfTest != nil && !selfTestPasses(p, digest, c) {
		add(CodeSelfTestFailed)
	}
	return codes
}

func checkEvidence(p Patch, c Context, add func(string)) {
	if len(p.Evidence) == 0 {
		add(CodeEvidenceRequired)
		return
	}
	agents := map[string]bool{}
	for _, seq := range p.Evidence {
		d, ok := c.Evidence(seq)
		if !ok {
			add(CodeEvidenceUnknown)
			continue
		}
		if d.Reason == "unauthenticated" || d.Actor.Grade == "unknown" || (c.RequireVerified && d.Actor.Grade != identity.GradeVerified) {
			add(CodeEvidenceUnproven)
			continue
		}
		agents[d.Actor.Agent] = true
	}
	for _, a := range p.Agents() {
		switch {
		case a == policy.Any:
			add(CodeWildcardAgent)
		case !agents[a]:
			add(CodeAgentNotEvidenced)
		}
	}
}

func selfTestPasses(p Patch, digest string, c Context) bool {
	after := Apply(c.State, p, digest)
	decide := func(call Call) string {
		pc := policy.Call{Agent: call.Agent, Grade: identity.GradeVerified, Server: call.Server, Op: call.Op,
			Object: call.Object, HasObject: call.Object != "", Readable: true, ArgsExact: true}
		pc.Tier = c.Tier(after, call.Server, call.Op)
		return policy.Decide(pc, after, c.Now).Effect
	}
	for _, call := range p.SelfTest.Deny {
		if decide(call) != policy.Deny {
			return false
		}
	}
	for _, call := range p.SelfTest.Allow {
		if decide(call) != policy.Allow {
			return false
		}
	}
	return true
}

// Change is one recorded call whose effect a candidate rule set changes.
type Change struct {
	Seq    int64  `json:"seq"`
	Agent  string `json:"agent"`
	Server string `json:"server"`
	Op     string `json:"op"`
	Object string `json:"object,omitempty"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// Replay decides recorded calls again under two rule sets, each at the
// record's time, and lists those whose effect differs. Mode is not part
// of the comparison: replay shows what the rules say.
func Replay(before, after *policy.State, recs []record.Decision, tier func(s *policy.State, server, op string) string) []Change {
	var out []Change
	for _, d := range recs {
		if !d.Readable || d.Reason == "unauthenticated" {
			continue
		}
		at, err := time.Parse("2006-01-02T15:04:05.000Z", d.TS)
		if err != nil {
			continue
		}
		decide := func(s *policy.State) string {
			c := policy.Call{Agent: d.Actor.Agent, Grade: identity.GradeVerified, Server: d.Server, Op: d.Op,
				Object: d.Object, HasObject: d.Object != "", Readable: true,
				ArgsExact: d.Args == nil || d.Args.Withheld == ""}
			c.Tier = d.Tier
			if c.Tier != "protocol" {
				c.Tier = tier(s, d.Server, d.Op)
			}
			return policy.Decide(c, s, at).Effect
		}
		b, a := decide(before), decide(after)
		if a != b {
			out = append(out, Change{Seq: d.Seq, Agent: d.Actor.Agent, Server: d.Server, Op: d.Op, Object: d.Object, Before: b, After: a})
		}
	}
	return out
}
