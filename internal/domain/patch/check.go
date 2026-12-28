package patch

import (
	"cmp"
	"math"
	"slices"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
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
	CodeEvidenceTooLong   = "evidence_too_long"
	CodeEvidenceUnproven  = "evidence_unverified"
	CodeAgentNotEvidenced = "agent_not_in_evidence"
	CodeWildcardAgent     = "wildcard_agent"
	CodeSelfTestRequired  = "self_test_required"
	CodeSelfTestFailed    = "self_test_failed"
	CodeRevokeUnknown     = "revoke_unknown"
	CodeRevokeTwice       = "revoke_twice"
	CodeUnknownServer     = "unknown_server"
	CodeKeyRetired        = "key_retired"
)

// MaxEvidence bounds the records a new patch may name: each is read. One
// in the journal is not held to it.
const MaxEvidence = 1000

// Context is what the checker knows about the journal and configuration.
type Context struct {
	State *policy.State
	// Accepted maps the digest of every accepted patch to its class.
	Accepted map[string]string
	Revoked  map[string]bool
	Servers  map[string]bool
	// Evidence returns the decision record with a seq, if there is one.
	Evidence func(seq int64) (record.Decision, bool)
	// Operation describes an operation under a rule set, for self-tests.
	Operation func(s *policy.State, server, op string) policy.Operation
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
	if signer != nil {
		checkKey(p, *signer, add)
		if signer.RetiredAfter > 0 {
			add(CodeKeyRetired)
		}
	} else if widening(p.Class) {
		add(CodeGuardianWidens)
	}
	if p.Expires != "" {
		if expires, _ := time.Parse(time.RFC3339, p.Expires); !expires.After(c.Now) {
			add(CodeExpired)
		}
	}
	if guardian {
		maxTTL := c.ProposalTTL
		if signer != nil {
			maxTTL = signer.MaxTTL
		}
		checkGuardian(p, maxTTL, c.Now, c.Evidence, MaxEvidence, c.RequireVerified, add)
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
	for _, a := range p.Approve {
		if !c.Servers[a.Server] {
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

// RecordedLeeway absorbs the gap between the checker's clock and the
// time the journal gives the patch record.
const RecordedLeeway = time.Minute

// Recheck returns the codes that still apply to a patch read back from
// the journal at seq, recorded at time at. It holds whoever wrote the
// record: the key's classes and retirement, and for a guardian key the
// bounds of R-7, R-8 and R-9 measured from the record's time. evidence
// returns only decision records before seq.
func Recheck(p Patch, signer Key, seq int64, at time.Time, evidence func(seq int64) (record.Decision, bool)) []string {
	var codes []string
	add := func(code string) {
		if !slices.Contains(codes, code) {
			codes = append(codes, code)
		}
	}
	checkKey(p, signer, add)
	if signer.RetiredAfter > 0 && seq > signer.RetiredAfter {
		add(CodeKeyRetired)
	}
	if signer.Role == RoleGuardian {
		checkGuardian(p, signer.MaxTTL+RecordedLeeway, at, evidence, math.MaxInt, false, add)
	}
	return codes
}

// widening: a class no guardian signs (R-7).
func widening(class string) bool {
	return class == Widen || class == Revoke || class == Settings || class == Approve
}

func checkKey(p Patch, k Key, add func(string)) {
	if k.Role == RoleGuardian && (widening(p.Class)) {
		add(CodeGuardianWidens)
	}
	if !k.May(p.Class) {
		add(CodeClassNotAllowed)
	}
}

func checkGuardian(p Patch, maxTTL time.Duration, now time.Time, evidence func(int64) (record.Decision, bool), maxEvidence int, requireVerified bool, add func(string)) {
	expires, err := time.Parse(time.RFC3339, p.Expires)
	switch {
	case p.Expires == "" || err != nil:
		add(CodeExpiryRequired)
	case expires.Sub(now) > maxTTL:
		add(CodeTTLTooLong)
	}
	if len(p.Evidence) == 0 {
		add(CodeEvidenceRequired)
		return
	}
	if len(p.Evidence) > maxEvidence {
		add(CodeEvidenceTooLong)
		return
	}
	agents := map[string]bool{}
	for _, seq := range p.Evidence {
		d, ok := evidence(seq)
		if !ok {
			add(CodeEvidenceUnknown)
			continue
		}
		if !d.Authenticated() || d.Actor.Grade == identity.GradeUnknown || (requireVerified && d.Actor.Grade != identity.GradeVerified) {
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
		pc := policy.Call{Agent: call.Agent, Person: call.Person, Grade: identity.GradeVerified, Server: call.Server, Readable: true, ArgsExact: true}
		pc.Target, pc.Invalid = target(call.Op, call.Object, c.Operation(after, call.Server, call.Op))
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

// target gives an operation and object, as a patch or a record names them,
// the meaning they have under a rule set.
func target(op, object string, known policy.Operation) (t catalog.Target, invalid string) {
	if known.Whole {
		invalid = policy.ReasonNotRead
	}
	return catalog.Target{Op: op, Tool: known.Tool, Tier: known.Tier, Object: object, HasObject: object != "", Built: known.Built}, invalid
}

// recorded is a recorded call as a rule set reads it.
func recorded(d record.Decision, operation func(op string) policy.Operation) policy.Call {
	c := policy.Call{Agent: d.Actor.Agent, Person: d.Actor.Principal, Grade: d.Actor.Grade, Server: d.Server, Readable: d.Readable,
		ArgsExact: d.Args == nil || d.Args.Withheld == ""}
	if d.Tier == catalog.Protocol {
		c.Target = catalog.Target{Op: d.Op, Tier: d.Tier}
		return c
	}
	c.Target, c.Invalid = target(d.Op, d.Object, operation(d.Op))
	for _, t := range d.Targets[min(1, len(d.Targets)):] {
		also, invalid := target(t.Op, t.Object, operation(t.Op))
		c.Also, c.Invalid = append(c.Also, also), cmp.Or(c.Invalid, invalid)
	}
	return c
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
func Replay(before, after *policy.State, recs []record.Decision, operation func(s *policy.State, server, op string) policy.Operation) []Change {
	var out []Change
	for _, d := range recs {
		if !d.Readable || !d.Authenticated() {
			continue
		}
		at, err := time.Parse(record.TimeLayout, d.TS)
		if err != nil {
			continue
		}
		decide := func(s *policy.State) string {
			c := recorded(d, func(op string) policy.Operation { return operation(s, d.Server, op) })
			c.Grade = identity.GradeVerified
			return policy.Decide(c, s, at).Effect
		}
		b, a := decide(before), decide(after)
		if a != b {
			out = append(out, Change{Seq: d.Seq, Agent: d.Actor.Agent, Server: d.Server, Op: d.Op, Object: d.Object, Before: b, After: a})
		}
	}
	return out
}
