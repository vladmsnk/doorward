package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
)

// Sign makes a JWT. doorward itself never issues tokens; this serves
// tests and the demo identity provider.
func Sign(claims map[string]any, alg, kid string, key crypto.Signer) (string, error) {
	return SignTyped("JWT", claims, alg, kid, key)
}

// SignTyped is Sign with a typ of the caller's.
func SignTyped(typ string, claims map[string]any, alg, kid string, key crypto.Signer) (string, error) {
	head, err := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": typ})
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(head) + "." + base64.RawURLEncoding.EncodeToString(body)
	sum := sha256.Sum256([]byte(input))
	var sig []byte
	switch alg {
	case "RS256":
		sig, err = key.Sign(rand.Reader, sum[:], crypto.SHA256)
	case "PS256":
		sig, err = key.Sign(rand.Reader, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	case "ES256":
		priv, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return "", ErrKeyType
		}
		var r, s *big.Int
		r, s, err = ecdsa.Sign(rand.Reader, priv, sum[:])
		if err == nil {
			sig = make([]byte, 64)
			r.FillBytes(sig[:32])
			s.FillBytes(sig[32:])
		}
	case "EdDSA":
		sig, err = key.Sign(rand.Reader, []byte(input), crypto.Hash(0))
	default:
		return "", ErrAlg
	}
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// PublicJWK writes a public key as a JWK (RFC 7517, RFC 8037).
func PublicJWK(kid, alg string, pub crypto.PublicKey) (map[string]string, error) {
	enc := base64.RawURLEncoding.EncodeToString
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return map[string]string{"kty": "RSA", "kid": kid, "alg": alg, "use": "sig", "n": enc(k.N.Bytes()), "e": enc(big.NewInt(int64(k.E)).Bytes())}, nil
	case *ecdsa.PublicKey:
		raw, err := k.Bytes()
		if err != nil {
			return nil, err
		}
		return map[string]string{"kty": "EC", "kid": kid, "alg": alg, "use": "sig", "crv": "P-256", "x": enc(raw[1:33]), "y": enc(raw[33:])}, nil
	case ed25519.PublicKey:
		return map[string]string{"kty": "OKP", "kid": kid, "alg": alg, "use": "sig", "crv": "Ed25519", "x": enc(k)}, nil
	}
	return nil, errors.New("identity: unsupported key")
}
