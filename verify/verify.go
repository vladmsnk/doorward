// Command doorward-verify checks an exported doorward journal without
// sharing any code with doorward (spec/verifier.md).
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

type head struct {
	Seq  int64  `json:"seq"`
	Prev string `json:"prev"`
	Kind string `json:"kind"`
	Hash string `json:"hash"`
}

type trustKey struct {
	KID       string `json:"kid"`
	PublicKey string `json:"public_key"`
}

type patchRecord struct {
	Digest      string `json:"digest"`
	JWS         string `json:"jws"`
	KID         string `json:"kid"`
	Class       string `json:"class"`
	RulesBefore string `json:"rules_before"`
	RulesAfter  string `json:"rules_after"`
}

type report struct {
	Records, Patches, Decisions int64
}

func sum(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func verify(r io.Reader) (report, error) {
	var rep report
	genesis := sum([]byte("doorward rules v1"))
	version := hex.EncodeToString(genesis)
	versions := map[string]bool{version: true}
	keys := map[string]ed25519.PublicKey{}
	prev := strings.Repeat("0", 64)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	line := int64(0)
	fail := func(format string, a ...any) (report, error) {
		return rep, fmt.Errorf("line %d: %s", line, fmt.Sprintf(format, a...))
	}
	for sc.Scan() {
		line++
		raw := sc.Bytes()
		canon, err := canonical(raw, "")
		if err != nil || !bytes.Equal(canon, raw) {
			return fail("not canonical")
		}
		var h head
		if err := json.Unmarshal(raw, &h); err != nil {
			return fail("not a record")
		}
		body, err := canonical(raw, "hash")
		if err != nil || hex.EncodeToString(sum(body)) != h.Hash {
			return fail("hash does not match")
		}
		if h.Seq != rep.Records+1 {
			return fail("seq %d after %d", h.Seq, rep.Records)
		}
		if h.Prev != prev {
			return fail("prev is not the previous hash")
		}
		prev = h.Hash
		rep.Records++
		switch h.Kind {
		case "trust":
			var t struct{ Keys []trustKey }
			if err := json.Unmarshal(raw, &t); err != nil {
				return fail("trust record")
			}
			keys = map[string]ed25519.PublicKey{}
			for _, k := range t.Keys {
				pub, err := base64.RawURLEncoding.DecodeString(k.PublicKey)
				if err != nil || len(pub) != ed25519.PublicKeySize {
					return fail("trust key %s", k.KID)
				}
				keys[k.KID] = pub
			}
		case "patch":
			var p patchRecord
			if err := json.Unmarshal(raw, &p); err != nil {
				return fail("patch record")
			}
			if err := checkPatch(p, keys); err != nil {
				return fail("%v", err)
			}
			if p.RulesBefore != version {
				return fail("rules_before is not the version in force")
			}
			before, _ := hex.DecodeString(version)
			digest, _ := hex.DecodeString(p.Digest)
			version = hex.EncodeToString(sum(before, digest))
			if p.RulesAfter != version {
				return fail("rules_after is not the recomputed version")
			}
			versions[version] = true
			rep.Patches++
		case "decision":
			var d struct{ Rules string }
			if err := json.Unmarshal(raw, &d); err != nil {
				return fail("decision record")
			}
			if !versions[d.Rules] {
				return fail("decision under a rule set version no patch produced")
			}
			rep.Decisions++
		}
	}
	if err := sc.Err(); err != nil {
		return rep, err
	}
	return rep, nil
}

func checkPatch(p patchRecord, keys map[string]ed25519.PublicKey) error {
	parts := strings.Split(p.JWS, ".")
	if len(parts) != 3 {
		return errors.New("jws is not compact")
	}
	rawHead, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	payload, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return errors.New("jws is not base64url")
	}
	var jh struct{ Alg, Kid string }
	if err := json.Unmarshal(rawHead, &jh); err != nil || jh.Alg != "EdDSA" || jh.Kid != p.KID {
		return errors.New("jws header")
	}
	pub, ok := keys[p.KID]
	if !ok {
		return fmt.Errorf("key %s is not in the trust record", p.KID)
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return errors.New("signature does not verify")
	}
	if hex.EncodeToString(sum(payload)) != p.Digest {
		return errors.New("digest is not the payload's SHA-256")
	}
	if canon, err := canonical(payload, ""); err != nil || !bytes.Equal(canon, payload) {
		return errors.New("payload is not canonical")
	}
	var body struct{ Class string }
	if err := json.Unmarshal(payload, &body); err != nil || body.Class != p.Class {
		return errors.New("class differs from the signed patch")
	}
	return nil
}

func main() {
	in := io.Reader(os.Stdin)
	if len(os.Args) > 1 && os.Args[1] != "-" {
		f, err := os.Open(os.Args[1]) //nolint:gosec // the person running the verifier names the file
		if err != nil {
			fmt.Fprintln(os.Stderr, "doorward-verify:", err)
			os.Exit(2)
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	rep, err := verify(in)
	if err != nil {
		fmt.Fprintln(os.Stderr, "doorward-verify:", err)
		os.Exit(1)
	}
	fmt.Printf("ok: %d records, %d patches, %d decisions\n", rep.Records, rep.Patches, rep.Decisions)
}
