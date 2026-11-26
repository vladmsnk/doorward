package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

var ErrJWKS = errors.New("identity: not a usable JWK set")

type Key struct {
	Alg    string
	Public crypto.PublicKey
}

// KeySet maps key ids to signature keys.
type KeySet map[string]Key

// ParseJWKS reads a JWK set (RFC 7517). Keys for encryption, keys without
// a kid, RSA keys under 2048 bits and unknown key types are left out.
func ParseJWKS(data []byte) (KeySet, error) {
	v, err := canonical.Parse(data)
	if err != nil || v.Get("keys") == nil || v.Get("keys").Kind() != canonical.Array {
		return nil, ErrJWKS
	}
	ks := KeySet{}
	for _, k := range v.Get("keys").Items() {
		kid := str(k.Get("kid"))
		if kid == "" || str(k.Get("use")) == "enc" {
			continue
		}
		if pub := publicKey(k); pub != nil {
			ks[kid] = Key{Alg: str(k.Get("alg")), Public: pub}
		}
	}
	return ks, nil
}

func b64(v *canonical.Value) []byte {
	b, err := base64.RawURLEncoding.DecodeString(str(v))
	if err != nil {
		return nil
	}
	return b
}

func publicKey(k *canonical.Value) crypto.PublicKey {
	switch str(k.Get("kty")) {
	case "RSA":
		n, e := b64(k.Get("n")), b64(k.Get("e"))
		if len(n) == 0 || len(e) == 0 || len(e) > 4 {
			return nil
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 || pub.E < 3 {
			return nil
		}
		return pub
	case "EC":
		x, y := b64(k.Get("x")), b64(k.Get("y"))
		if str(k.Get("crv")) != "P-256" || len(x) != 32 || len(y) != 32 {
			return nil
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil
		}
		return pub
	case "OKP":
		x := b64(k.Get("x"))
		if str(k.Get("crv")) != "Ed25519" || len(x) != ed25519.PublicKeySize {
			return nil
		}
		return ed25519.PublicKey(x)
	}
	return nil
}
