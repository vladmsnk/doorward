package record

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

// Link is a record's place in the chain.
type Link struct {
	Seq  uint64
	Hash Digest
}

// Seal makes r the record after prev (nil for the first record) and
// returns its journal line in canonical form. It fills every member of the
// header except TS, which is the caller's.
func Seal(r Record, prev *Link) ([]byte, error) {
	h := r.header()
	h.SchemaVersion, h.Kind, h.Hash = SchemaVersion, r.kind(), ""
	h.Seq, h.PrevHash = follows(prev)

	body, err := encode(r)
	if err != nil {
		return nil, err
	}
	h.Hash = DigestOf(body)
	return encode(r)
}

// LinkOf returns the place of a sealed record.
func LinkOf(r Record) Link {
	h := r.header()
	return Link{Seq: h.Seq, Hash: h.Hash}
}

func follows(prev *Link) (uint64, Digest) {
	if prev == nil {
		return 0, ZeroDigest
	}
	return prev.Seq + 1, prev.Hash
}

func encode(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return canonical.Transform(raw)
}

var (
	ErrMalformed    = errors.New("not a journal record")
	ErrHashMismatch = errors.New("the record's hash does not match its content")
	ErrBrokenLink   = errors.New("the record does not follow the one before it")
)

// Check reports whether line is the record after prev (nil for the first
// record): its hash matches its content, and its seq and prev_hash
// continue the chain. It needs no knowledge of kinds or other members.
func Check(line []byte, prev *Link) (Link, error) {
	// Transform refuses duplicate member names, which encoding/json
	// would resolve silently.
	canon, err := canonical.Transform(line)
	if err != nil {
		return Link{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(canon, &members); err != nil {
		return Link{}, ErrMalformed
	}
	// Each member is read by its exact name: decoding into a struct
	// would also accept "SEQ" or "Hash".
	var (
		seq            uint64
		hash, prevHash Digest
	)
	if json.Unmarshal(members["seq"], &seq) != nil ||
		json.Unmarshal(members["hash"], &hash) != nil ||
		json.Unmarshal(members["prev_hash"], &prevHash) != nil ||
		!hash.valid() || !prevHash.valid() {
		return Link{}, ErrMalformed
	}

	delete(members, "hash")
	body, err := encode(members)
	if err != nil {
		return Link{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if DigestOf(body) != hash {
		return Link{}, ErrHashMismatch
	}
	if wantSeq, wantPrev := follows(prev); seq != wantSeq || prevHash != wantPrev {
		return Link{}, ErrBrokenLink
	}
	return Link{Seq: seq, Hash: hash}, nil
}
