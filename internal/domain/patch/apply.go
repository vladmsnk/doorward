package patch

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/policy"
)

// NextVersion is SHA-256 over the previous version and the patch digest,
// both as raw 32 bytes.
func NextVersion(prev, digest string) string {
	h := sha256.New()
	h.Write(mustHex(prev))
	h.Write(mustHex(digest))
	return hex.EncodeToString(h.Sum(nil))
}

// Apply returns the rule set after an accepted patch. s is not changed.
func Apply(s *policy.State, p Patch, digest string) *policy.State {
	next := &policy.State{
		Version:       NextVersion(s.Version, digest),
		Rules:         slices.Clone(s.Rules),
		Modes:         maps.Clone(s.Modes),
		Confirmations: maps.Clone(s.Confirmations),
		Approvals:     slices.Clone(s.Approvals),
	}
	var expires time.Time
	if p.Expires != "" {
		expires, _ = time.Parse(time.RFC3339, p.Expires)
	}
	switch p.Class {
	case Widen, Narrow, ObserveC:
		for i, r := range p.Rules {
			next.Rules = append(next.Rules, policy.Active{ID: fmt.Sprintf("%s/%d", digest[:12], i), Patch: digest, Rule: r, Expires: expires})
		}
	case Revoke:
		next.Rules = slices.DeleteFunc(next.Rules, func(a policy.Active) bool { return a.Patch == p.Revoke })
	case Approve:
		for _, a := range p.Approve {
			next.Approvals = append(next.Approvals, policy.ActiveApproval{Approval: a, Patch: digest, Expires: expires})
		}
	case Settings:
		for _, m := range p.Modes {
			next.Modes[m.Server] = m.Mode
		}
		for _, c := range p.Catalog {
			next.Confirmations[c.Server+"\x00"+c.Op] = c
		}
	}
	return next
}

func mustHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}
