package record

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

// Digest is "sha256:" and 64 lower-case hex digits.
type Digest string

const digestPrefix = "sha256:"

// ZeroDigest is the prev_hash of the first record.
var ZeroDigest = Digest(digestPrefix + strings.Repeat("0", sha256.Size*2))

func DigestOf(data []byte) Digest {
	sum := sha256.Sum256(data)
	return Digest(digestPrefix + hex.EncodeToString(sum[:]))
}

func (d Digest) valid() bool {
	digits, ok := strings.CutPrefix(string(d), digestPrefix)
	if !ok || len(digits) != sha256.Size*2 {
		return false
	}
	return strings.Trim(digits, "0123456789abcdef") == ""
}

var ErrInvalidText = errors.New("not valid UTF-8")

// ArgumentsDigest hashes a call's arguments in canonical form. It fails
// when they have none (spec/canonical.md).
func ArgumentsDigest(arguments []byte) (Digest, error) {
	canon, err := canonicalArguments(arguments)
	if err != nil {
		return "", err
	}
	return DigestOf(canon), nil
}

// LogicalOpID names what a call asks for: the same for every retry.
func LogicalOpID(server, tool string, arguments []byte) (Digest, error) {
	if !utf8.ValidString(server) || !utf8.ValidString(tool) {
		return "", ErrInvalidText
	}
	canon, err := canonicalArguments(arguments)
	if err != nil {
		return "", err
	}
	// Written in canonical form directly: members in sorted order, each
	// value already canonical. Passing the object through Transform again
	// would count one more level of nesting than the arguments have.
	var op []byte
	op = append(op, `{"arguments":`...)
	op = append(op, canon...)
	op = append(op, `,"server":`...)
	op = append(op, canonical.String(server)...)
	op = append(op, `,"tool":`...)
	op = append(op, canonical.String(tool)...)
	op = append(op, '}')
	return DigestOf(op), nil
}

func canonicalArguments(arguments []byte) ([]byte, error) {
	if len(arguments) == 0 {
		arguments = []byte("{}")
	}
	return canonical.Transform(arguments)
}
