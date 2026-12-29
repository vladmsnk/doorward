package catalog

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

type ProfileOp struct {
	Op         string `json:"op"`
	Tier       string `json:"tier"`
	ObjectArg  string `json:"object_arg,omitempty"`
	Permission string `json:"permission,omitempty"`
	Note       string `json:"note,omitempty"`
}

// Profile is a reviewed description of one kind of service.
type Profile struct {
	Profile    string      `json:"profile"`
	Source     string      `json:"source"`
	Operations []ProfileOp `json:"operations"`
}

var ErrProfile = errors.New("catalog: invalid profile")

func ParseProfile(data []byte) (Profile, error) {
	var p Profile
	if err := json.Unmarshal(data, &p); err != nil {
		return p, fmt.Errorf("%w: %w", ErrProfile, err)
	}
	seen := map[string]bool{}
	for _, op := range p.Operations {
		if op.Op == "" || !ValidTier(op.Tier) || seen[op.Op] {
			return p, fmt.Errorf("%w: operation %q", ErrProfile, op.Op)
		}
		seen[op.Op] = true
	}
	return p, nil
}

// Draft confirms, for one server, every observed tool the profile names,
// with the digest the server describes now. Tools the profile does not
// name are returned as unknown and stay unconfirmed.
func Draft(server string, p Profile, observed []record.Tool) (confirmed []Confirmation, unknown []string) {
	ops := map[string]ProfileOp{}
	for _, op := range p.Operations {
		ops[op.Op] = op
	}
	for _, t := range observed {
		op, ok := ops[t.Name]
		if !ok {
			unknown = append(unknown, t.Name)
			continue
		}
		confirmed = append(confirmed, Confirmation{Server: server, Op: t.Name, Digest: t.Digest, Tier: op.Tier, ObjectArg: op.ObjectArg})
	}
	return confirmed, unknown
}

// DraftFromHints confirms every observed tool at the tier its own hints
// suggest. The server wrote the hints, so the draft proves nothing until
// a person has read it.
func DraftFromHints(server string, observed []record.Tool) []Confirmation {
	var out []Confirmation
	for _, t := range observed {
		out = append(out, Confirmation{Server: server, Op: t.Name, Digest: t.Digest, Tier: Suggest(t)})
	}
	return out
}
