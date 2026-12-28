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
	"slices"
	"strings"
	"time"
)

// key is a patch signing key and what it may sign (spec/patch.md).
type key struct {
	role         string
	classes      []string
	pub          ed25519.PublicKey
	maxTTL       time.Duration
	retiredAfter int64
}

var headMembers = []string{"schema", "seq", "prev", "ts", "kind", "hash"}

// members lists each kind's members after the head; "?" marks optional.
var members = map[string][]string{
	"decision": {"attempt", "server", "method", "op", "object?", "tier", "readable", "unreadable?", "actor", "args?", "rules", "effect", "rule", "reason", "enforced", "forwarded", "watch?", "targets?", "check?"},
	"outcome":  {"attempt", "status", "http", "ms", "answer?"},
	"patch":    {"digest", "jws", "kid", "class", "rules_before", "rules_after"},
	"trust":    {"keys"},
	"catalog":  {"server", "tools"},
	"gap":      {"missed", "from", "to"},
	"stop":     {"attempt", "action", "cause", "source", "rules", "rule", "reason", "withdrawn", "at", "ms", "connection", "cancel", "answer", "messages"},
	"signal":   {"jti", "issuer", "event", "session", "subject", "before", "sha256"},
}

func hasMembers(n *node, kind string) bool {
	want := map[string]bool{}
	for _, m := range append(slices.Clone(headMembers), members[kind]...) {
		name, optional := strings.CutSuffix(m, "?")
		want[name] = !optional
	}
	for _, name := range n.names() {
		if _, ok := want[name]; !ok {
			return false
		}
		want[name] = false
	}
	for _, required := range want {
		if required {
			return false
		}
	}
	return true
}

type report struct {
	Records, Patches, Decisions, Stops int64
}

// String leaves stops out when there are none, so that a journal of
// before schema 2 gives the same output as ever.
func (r report) String() string {
	s := fmt.Sprintf("ok: %d records, %d patches, %d decisions", r.Records, r.Patches, r.Decisions)
	if r.Stops > 0 {
		s += fmt.Sprintf(", %d stops", r.Stops)
	}
	return s
}

func sum(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

const recordTime = "2006-01-02T15:04:05.000Z"

// verify checks a journal. With pinned keys, patch signatures are checked
// against them and trust records grant nothing: a journal cannot bring
// its own key.
func verify(r io.Reader, pinned map[string]key) (report, error) {
	var rep report
	version := hex.EncodeToString(sum([]byte("doorward rules v1")))
	versions := map[string]bool{version: true}
	keys := map[string]key{}
	if pinned != nil {
		keys = pinned
	}
	attributable := map[int64]string{}
	past := newHistory()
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
		v, _ := parse(raw)
		n := v.(*node)
		kind := n.get("kind").text()
		schema := n.get("schema").int()
		if _, ok := members[kind]; !ok || schema != schemaOf(kind, n) || !hasMembers(n, kind) {
			return fail("not a record of a known kind with its schema and members")
		}
		body, err := canonical(raw, "hash")
		if err != nil || hex.EncodeToString(sum(body)) != n.get("hash").text() {
			return fail("hash does not match")
		}
		seq := n.get("seq").int()
		if seq != rep.Records+1 {
			return fail("seq %d after %d", seq, rep.Records)
		}
		if n.get("prev").text() != prev {
			return fail("prev is not the previous hash")
		}
		prev = n.get("hash").text()
		rep.Records++
		switch kind {
		case "trust":
			if pinned != nil {
				break
			}
			if keys, err = trustKeys(n.get("keys")); err != nil {
				return fail("%v", err)
			}
		case "patch":
			at, err := time.Parse(recordTime, n.get("ts").text())
			if err != nil {
				return fail("ts")
			}
			if err := checkPatch(n, seq, at, keys, attributable); err != nil {
				return fail("%v", err)
			}
			if n.get("rules_before").text() != version {
				return fail("rules_before is not the version in force")
			}
			before, _ := hex.DecodeString(version)
			digest, _ := hex.DecodeString(n.get("digest").text())
			version = hex.EncodeToString(sum(before, digest))
			if n.get("rules_after").text() != version {
				return fail("rules_after is not the recomputed version")
			}
			versions[version] = true
			past.patch(n)
			rep.Patches++
		case "decision":
			if !versions[n.get("rules").text()] {
				return fail("decision under a rule set version no patch produced")
			}
			actor := n.get("actor")
			if r := n.get("reason").text(); r != "unauthenticated" && r != "token_revoked" && actor.get("grade").text() != "unknown" {
				attributable[seq] = actor.get("agent").text()
			}
			past.decision(n)
			rep.Decisions++
		case "outcome":
			if err := past.outcome(n); err != nil {
				return fail("%v", err)
			}
		case "gap":
			past.missed += n.get("missed").int()
		case "signal":
			if err := past.signal(n); err != nil {
				return fail("%v", err)
			}
		case "stop":
			if err := past.stop(n, versions); err != nil {
				return fail("%v", err)
			}
			rep.Stops++
		}
	}
	if err := sc.Err(); err != nil {
		return rep, err
	}
	return rep, nil
}

func trustKeys(list *node) (map[string]key, error) {
	keys := map[string]key{}
	for _, k := range list.items() {
		kid := k.get("kid").text()
		var classes []string
		for _, c := range k.get("classes").items() {
			classes = append(classes, c.text())
		}
		ttl := k.get("max_ttl_s").int()
		retired := k.get("retired_after").int()
		parsed, err := newKey(kid, k.get("role").text(), classes, k.get("public_key").text(), time.Duration(ttl)*time.Second, retired)
		if err != nil {
			return nil, err
		}
		keys[kid] = parsed
	}
	return keys, nil
}

func newKey(kid, role string, classes []string, public string, maxTTL time.Duration, retiredAfter int64) (key, error) {
	pub, err := base64.RawURLEncoding.DecodeString(public)
	if err != nil || len(pub) != ed25519.PublicKeySize || kid == "" || (role != "human" && role != "guardian") || retiredAfter < 0 {
		return key{}, fmt.Errorf("trust key %q", kid)
	}
	return key{role: role, classes: classes, pub: pub, maxTTL: maxTTL, retiredAfter: retiredAfter}, nil
}

// guardianLeeway matches the gap doorward allows between its checker's
// clock and the record's ts.
const guardianLeeway = time.Minute

func checkPatch(rec *node, seq int64, at time.Time, keys map[string]key, attributable map[int64]string) error {
	kid, class := rec.get("kid").text(), rec.get("class").text()
	parts := strings.Split(rec.get("jws").text(), ".")
	if len(parts) != 3 {
		return errors.New("jws is not compact")
	}
	rawHead, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	payload, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return errors.New("jws is not base64url")
	}
	hv, err := parse(rawHead)
	if err != nil {
		return errors.New("jws header")
	}
	jh := hv.(*node)
	if jh.get("alg").text() != "EdDSA" || jh.get("kid").text() != kid || jh.get("typ").text() != "doorward-patch+json" || jh.get("crit") != nil {
		return errors.New("jws header")
	}
	k, ok := keys[kid]
	if !ok {
		return fmt.Errorf("key %s is not a trusted key", kid)
	}
	if !ed25519.Verify(k.pub, []byte(parts[0]+"."+parts[1]), sig) {
		return errors.New("signature does not verify")
	}
	if hex.EncodeToString(sum(payload)) != rec.get("digest").text() {
		return errors.New("digest is not the payload's SHA-256")
	}
	if canon, err := canonical(payload, ""); err != nil || !bytes.Equal(canon, payload) {
		return errors.New("payload is not canonical")
	}
	pv, _ := parse(payload)
	p := pv.(*node)
	if p.get("class").text() != class {
		return errors.New("class differs from the signed patch")
	}
	guardian := k.role == "guardian"
	if !slices.Contains(k.classes, class) || (guardian && (class == "widen" || class == "revoke" || class == "settings" || class == "approve")) {
		return fmt.Errorf("key %s may not sign a %s patch", kid, class)
	}
	if k.retiredAfter > 0 && seq > k.retiredAfter {
		return fmt.Errorf("key %s was retired after seq %d", kid, k.retiredAfter)
	}
	if guardian {
		return checkGuardian(p, at, k.maxTTL, seq, attributable)
	}
	return nil
}

// checkGuardian holds a guardian patch to R-8 and R-9 as recorded.
func checkGuardian(p *node, at time.Time, maxTTL time.Duration, seq int64, attributable map[int64]string) error {
	expires, err := time.Parse(time.RFC3339, p.get("expires").text())
	if err != nil {
		return errors.New("guardian patch without expiry (R-8)")
	}
	if expires.Sub(at) > maxTTL+guardianLeeway {
		return errors.New("guardian patch beyond its key's max_ttl (R-8)")
	}
	evidence := p.get("evidence").items()
	if len(evidence) == 0 {
		return errors.New("guardian patch without evidence (R-9)")
	}
	agents := map[string]bool{}
	for _, e := range evidence {
		s := e.int()
		agent, ok := attributable[s]
		if !ok || s >= seq {
			return fmt.Errorf("guardian evidence %d is not an attributable earlier decision (R-9)", s)
		}
		agents[agent] = true
	}
	for _, r := range p.get("rules").items() {
		if a := r.get("agent").text(); a == "*" || !agents[a] {
			return fmt.Errorf("guardian rule for agent %q not in its evidence (R-9)", a)
		}
	}
	return nil
}

// pinnedKeys reads the "keys" of a doorward.json, with doorward's
// defaults: a guardian key's max_ttl is 1h unless set.
func pinnedKeys(path string) (map[string]key, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the person running the verifier names the file
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Keys []struct {
			KID          string   `json:"kid"`
			Role         string   `json:"role"`
			Classes      []string `json:"classes"`
			PublicKey    string   `json:"public_key"`
			MaxTTL       string   `json:"max_ttl"`
			RetiredAfter int64    `json:"retired_after"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	keys := map[string]key{}
	for _, k := range cfg.Keys {
		var ttl time.Duration
		if k.MaxTTL != "" {
			if ttl, err = time.ParseDuration(k.MaxTTL); err != nil {
				return nil, fmt.Errorf("key %s: max_ttl", k.KID)
			}
		} else if k.Role == "guardian" {
			ttl = time.Hour
		}
		parsed, err := newKey(k.KID, k.Role, k.Classes, k.PublicKey, ttl, k.RetiredAfter)
		if err != nil {
			return nil, err
		}
		keys[k.KID] = parsed
	}
	return keys, nil
}

const usage = "usage: doorward-verify [--keys doorward.json] [export.jsonl | -]"

func main() {
	args := os.Args[1:]
	var pinned map[string]key
	if len(args) >= 2 && args[0] == "--keys" {
		var err error
		if pinned, err = pinnedKeys(args[1]); err != nil {
			fmt.Fprintln(os.Stderr, "doorward-verify: keys:", err)
			os.Exit(2)
		}
		args = args[2:]
	}
	in := io.Reader(os.Stdin)
	if len(args) > 1 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if len(args) == 1 && args[0] != "-" {
		f, err := os.Open(args[0]) //nolint:gosec // the person running the verifier names the file
		if err != nil {
			fmt.Fprintln(os.Stderr, "doorward-verify:", err)
			os.Exit(2)
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	if pinned == nil {
		fmt.Fprintln(os.Stderr, "doorward-verify: no --keys: patch signatures are checked against the journal's own trust records")
	}
	rep, err := verify(in, pinned)
	if err != nil {
		fmt.Fprintln(os.Stderr, "doorward-verify:", err)
		os.Exit(1)
	}
	fmt.Println(rep)
}
