package patch

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

const jwsType = "doorward-patch+json"

const (
	RoleHuman    = "human"
	RoleGuardian = "guardian"
)

// Key is a configured signing key.
type Key struct {
	KID     string
	Role    string
	Classes []string
	Public  ed25519.PublicKey
	MaxTTL  time.Duration
	// RetiredAfter, when set, is the last journal seq at which a patch
	// signed by this key counts.
	RetiredAfter int64
}

func (k Key) May(class string) bool {
	if k.Role == RoleGuardian && (class == Widen || class == Revoke || class == Settings) {
		return false
	}
	return slices.Contains(k.Classes, class)
}

var ErrTrust = errors.New("patch: invalid trust key")

// KeysOf turns the keys of a trust record into signing keys.
func KeysOf(keys []record.TrustKey) (map[string]Key, error) {
	out := map[string]Key{}
	for _, k := range keys {
		pub, err := base64.RawURLEncoding.DecodeString(k.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize || k.KID == "" || (k.Role != RoleHuman && k.Role != RoleGuardian) || k.RetiredAfter < 0 {
			return nil, ErrTrust
		}
		out[k.KID] = Key{KID: k.KID, Role: k.Role, Classes: k.Classes, Public: pub,
			MaxTTL: time.Duration(k.MaxTTLS) * time.Second, RetiredAfter: k.RetiredAfter}
	}
	return out, nil
}

// Sign returns the compact JWS (RFC 7515, EdDSA per RFC 8037) of a
// canonical payload.
func Sign(payload []byte, kid string, priv ed25519.PrivateKey) string {
	head, _ := canonical.Marshal(map[string]string{"alg": "EdDSA", "kid": kid, "typ": jwsType})
	input := b64(head) + "." + b64(payload)
	return input + "." + b64(ed25519.Sign(priv, []byte(input)))
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

var (
	ErrNotCanonical = errors.New("patch: payload is not canonical")
	ErrSignature    = errors.New("patch: bad signature")
	ErrUnknownKey   = errors.New("patch: unknown key")
)

// Open checks a JWS against the trusted keys and returns its payload and
// key id.
func Open(jws string, keys map[string]Key) ([]byte, string, error) {
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		return nil, "", ErrSignature
	}
	head, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	payload, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, "", ErrSignature
	}
	var h struct{ Alg, Kid, Typ string }
	hv, err := canonical.Parse(head)
	if err != nil || !only(hv, set("alg", "kid", "typ")) || json.Unmarshal(head, &h) != nil || h.Alg != "EdDSA" || h.Typ != jwsType {
		return nil, "", ErrSignature
	}
	k, ok := keys[h.Kid]
	if !ok {
		return nil, h.Kid, ErrUnknownKey
	}
	if !ed25519.Verify(k.Public, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, h.Kid, ErrSignature
	}
	again, err := canonical.Transform(payload)
	if err != nil || !bytes.Equal(again, payload) {
		return nil, h.Kid, ErrNotCanonical
	}
	return payload, h.Kid, nil
}

// PayloadOf returns the payload of a JWS without checking it, for showing.
func PayloadOf(jws string) ([]byte, error) {
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		return nil, ErrSignature
	}
	return base64.RawURLEncoding.DecodeString(parts[1])
}
