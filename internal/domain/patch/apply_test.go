package patch

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

func TestVersionVector(t *testing.T) {
	g := policy.Genesis()
	sum := sha256.Sum256([]byte("doorward rules v1"))
	if g.Version != hex.EncodeToString(sum[:]) {
		t.Fatal("v0")
	}
	d := strings.Repeat("ab", 32)
	raw, _ := hex.DecodeString(g.Version + d)
	want := sha256.Sum256(raw)
	if NextVersion(g.Version, d) != hex.EncodeToString(want[:]) {
		t.Fatal("v1")
	}
}

func TestApply(t *testing.T) {
	g := policy.Genesis()
	w, _ := Encode(widen())
	dw := Digest(w)
	s1 := Apply(g, widen(), dw)
	if len(s1.Rules) != 1 || s1.Rules[0].ID != dw[:12]+"/0" || len(g.Rules) != 0 {
		t.Fatal("apply widen changed genesis or missed a rule")
	}
	s2 := Apply(s1, narrow(), strings.Repeat("c", 64))
	if !s2.Rules[1].Expires.Equal(now.Add(time.Hour)) {
		t.Fatal("expiry")
	}
	s3 := Apply(s2, Patch{Type: Type, Class: Revoke, Issued: ts(0), Revoke: dw}, strings.Repeat("d", 64))
	if len(s3.Rules) != 1 || s3.Rules[0].Patch == dw {
		t.Fatal("revoke")
	}
	s4 := Apply(s3, Patch{Type: Type, Class: Settings, Issued: ts(0), Modes: []Mode{{"ci", policy.Enforce}},
		Catalog: []catalog.Confirmation{{Server: "ci", Op: "triggerBuild", Digest: strings.Repeat("e", 64), Tier: catalog.Write}}}, strings.Repeat("f", 64))
	if s4.Mode("ci") != policy.Enforce || s4.Confirmation("ci", "triggerBuild") == nil || s3.Mode("ci") != policy.Observe {
		t.Fatal("settings")
	}
}

func ctx() Context {
	g := policy.Genesis()
	return Context{
		State:    Apply(g, widen(), strings.Repeat("1", 64)),
		Accepted: map[string]string{strings.Repeat("1", 64): Widen, strings.Repeat("2", 64): Settings},
		Revoked:  map[string]bool{},
		Servers:  map[string]bool{"ci": true},
		Evidence: func(seq int64) (record.Decision, bool) {
			if seq == 5 {
				return record.Decision{Actor: record.Actor{Agent: "deploy-bot"}}, true
			}
			return record.Decision{}, false
		},
		Operation:   func(*policy.State, string, string) policy.Operation { return policy.Operation{Tier: catalog.Write} },
		ProposalTTL: time.Hour,
		Now:         now,
	}
}

func TestCheckCodes(t *testing.T) {
	human := &Key{KID: "anna", Role: RoleHuman, Classes: []string{Widen, Narrow, Revoke, Settings}}
	guardian := &Key{KID: "g", Role: RoleGuardian, Classes: []string{ObserveC, Narrow, Widen}, MaxTTL: time.Hour}
	if codes := Check(narrow(), strings.Repeat("9", 64), nil, ctx()); len(codes) != 0 {
		t.Fatalf("good proposal refused: %v", codes)
	}
	if codes := Check(widen(), strings.Repeat("9", 64), human, ctx()); len(codes) != 0 {
		t.Fatalf("human widen refused: %v", codes)
	}
	edit := func(f func(*Patch)) Patch { p := narrow(); f(&p); return p }
	cases := []struct {
		name   string
		p      Patch
		signer *Key
		want   string
	}{
		{"guardian key widens (R-7)", widen(), guardian, CodeGuardianWidens},
		{"proposal widens (R-7)", widen(), nil, CodeGuardianWidens},
		{"guardian settings (R-7)", Patch{Type: Type, Class: Settings, Issued: ts(0), Modes: []Mode{{"ci", "observe"}}}, guardian, CodeGuardianWidens},
		{"class not listed for key", Patch{Type: Type, Class: ObserveC, Issued: ts(0), Rules: []policy.Rule{{Agent: "a", Server: "ci", Ops: []string{"x"}, Effect: policy.Watch}}}, human, CodeClassNotAllowed},
		{"no expiry (R-8)", edit(func(p *Patch) { p.Expires = "" }), nil, CodeExpiryRequired},
		{"too long (R-8)", edit(func(p *Patch) { p.Expires = ts(3 * time.Hour) }), guardian, CodeTTLTooLong},
		{"expired", edit(func(p *Patch) { p.Expires = ts(-time.Minute) }), nil, CodeExpired},
		{"no evidence", edit(func(p *Patch) { p.Evidence = nil }), nil, CodeEvidenceRequired},
		{"unknown evidence", edit(func(p *Patch) { p.Evidence = []int64{5, 6} }), nil, CodeEvidenceUnknown},
		{"more evidence than is read", edit(func(p *Patch) { p.Evidence = slices.Repeat([]int64{5}, MaxEvidence+1) }), nil, CodeEvidenceTooLong},
		{"agent not in evidence (R-9)", edit(func(p *Patch) { p.Rules[0].Agent = "report-bot" }), nil, CodeAgentNotEvidenced},
		{"wildcard agent (R-9)", edit(func(p *Patch) { p.Rules[0].Agent = policy.Any }), nil, CodeWildcardAgent},
		{"no self-test", edit(func(p *Patch) { p.SelfTest = nil }), nil, CodeSelfTestRequired},
		{"self-test fails", edit(func(p *Patch) {
			p.SelfTest.Allow = []Call{{Agent: "deploy-bot", Server: "ci", Op: "triggerBuild"}}
		}), nil, CodeSelfTestFailed},
		{"unknown server", edit(func(p *Patch) { p.Rules[0].Server = "crm" }), nil, CodeUnknownServer},
		{"revoke unknown", Patch{Type: Type, Class: Revoke, Issued: ts(0), Revoke: strings.Repeat("3", 64)}, human, CodeRevokeUnknown},
		{"revoke settings", Patch{Type: Type, Class: Revoke, Issued: ts(0), Revoke: strings.Repeat("2", 64)}, human, CodeRevokeUnknown},
		{"retired key", widen(), &Key{KID: "old", Role: RoleHuman, Classes: []string{Widen}, RetiredAfter: 3}, CodeKeyRetired},
	}
	for _, c := range cases {
		if codes := Check(c.p, strings.Repeat("9", 64), c.signer, ctx()); !slices.Contains(codes, c.want) {
			t.Errorf("%s: got %v, want %s", c.name, codes, c.want)
		}
	}
	for _, reason := range []string{"unauthenticated", "token_revoked"} {
		forged := ctx()
		forged.Evidence = func(int64) (record.Decision, bool) {
			return record.Decision{Actor: record.Actor{Agent: "deploy-bot", Grade: "asserted"}, Reason: reason}, true
		}
		if codes := Check(narrow(), strings.Repeat("9", 64), nil, forged); !slices.Contains(codes, CodeEvidenceUnproven) {
			t.Errorf("%s evidence: %v", reason, codes)
		}
	}
	strict := ctx()
	strict.RequireVerified = true
	if codes := Check(narrow(), strings.Repeat("9", 64), nil, strict); !slices.Contains(codes, CodeEvidenceUnproven) {
		t.Errorf("asserted evidence with an issuer configured: %v", codes)
	}
	twice := ctx()
	twice.Revoked[strings.Repeat("1", 64)] = true
	if codes := Check(Patch{Type: Type, Class: Revoke, Issued: ts(0), Revoke: strings.Repeat("1", 64)}, strings.Repeat("9", 64), human, twice); !slices.Contains(codes, CodeRevokeTwice) {
		t.Errorf("revoke twice: %v", codes)
	}
}

func TestRecheck(t *testing.T) {
	human := Key{KID: "anna", Role: RoleHuman, Classes: []string{Widen}, RetiredAfter: 10}
	guardian := Key{KID: "g", Role: RoleGuardian, Classes: []string{Narrow}, MaxTTL: time.Hour}
	evidence := ctx().Evidence
	edit := func(f func(*Patch)) Patch { p := narrow(); f(&p); return p }
	if codes := Recheck(narrow(), guardian, 20, now, evidence); len(codes) != 0 {
		t.Fatalf("a guardian patch within its bounds: %v", codes)
	}
	if codes := Recheck(widen(), human, 10, now, evidence); len(codes) != 0 {
		t.Fatalf("a patch signed before retirement: %v", codes)
	}
	if codes := Recheck(edit(func(p *Patch) { p.Evidence = slices.Repeat([]int64{5}, MaxEvidence+1) }), guardian, 20, now, evidence); len(codes) != 0 {
		t.Fatalf("a patch from before the limit on evidence: %v", codes)
	}
	cases := []struct {
		name string
		p    Patch
		key  Key
		want string
	}{
		{"after retirement", widen(), human, CodeKeyRetired},
		{"class not listed", narrow(), human, CodeClassNotAllowed},
		{"guardian widens (R-7)", widen(), guardian, CodeGuardianWidens},
		{"no expiry (R-8)", edit(func(p *Patch) { p.Expires = "" }), guardian, CodeExpiryRequired},
		{"beyond max_ttl from the record (R-8)", edit(func(p *Patch) { p.Expires = ts(2 * time.Hour) }), guardian, CodeTTLTooLong},
		{"no evidence (R-9)", edit(func(p *Patch) { p.Evidence = nil }), guardian, CodeEvidenceRequired},
		{"agent not in evidence (R-9)", edit(func(p *Patch) { p.Rules[0].Agent = "report-bot" }), guardian, CodeAgentNotEvidenced},
	}
	for _, c := range cases {
		if codes := Recheck(c.p, c.key, 11, now, evidence); !slices.Contains(codes, c.want) {
			t.Errorf("%s: got %v, want %s", c.name, codes, c.want)
		}
	}
}

func TestReplay(t *testing.T) {
	g := policy.Genesis()
	s1 := Apply(g, widen(), strings.Repeat("1", 64))
	s2 := Apply(s1, narrow(), strings.Repeat("2", 64))
	recs := []record.Decision{
		{Head: record.Head{Seq: 1, TS: "2026-11-26T12:10:00.000Z"}, Server: "ci", Op: "triggerBuild", Readable: true, Actor: record.Actor{Agent: "deploy-bot"}},
		{Head: record.Head{Seq: 2, TS: "2026-11-26T12:10:00.000Z"}, Server: "ci", Op: "getJobs", Readable: true, Actor: record.Actor{Agent: "deploy-bot"}},
		{Head: record.Head{Seq: 3, TS: "2026-11-26T14:00:00.000Z"}, Server: "ci", Op: "triggerBuild", Readable: true, Actor: record.Actor{Agent: "deploy-bot"}},
	}
	operation := func(*policy.State, string, string) policy.Operation { return policy.Operation{Tier: catalog.Write} }
	changes := Replay(s1, s2, recs, operation)
	if len(changes) != 1 || changes[0].Seq != 1 || changes[0].Before != policy.Allow || changes[0].After != policy.Deny {
		t.Fatalf("%+v", changes)
	}
}
